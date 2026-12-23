package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

func TestApplicationAccessEndToEnd(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "ann", "ann@example.com", "Ann", "ann long password", "")
	ann, _ := f.db.UserByUsername(ctx, "ann")
	f.db.CreateGroup(ctx, admin.ID, "Staff", "", "")
	groups, _ := f.db.ListGroups(ctx)
	staff := groups[0].ID
	f.login()
	as := f.asUser("ann", "ann long password")

	// Open by default: ann reaches the consent page.
	if resp, _ := as.authorizeRedirect(as.authorizeParams("openid")); resp.StatusCode != http.StatusOK {
		t.Fatalf("open application: %d", resp.StatusCode)
	}

	// Limit the application to Staff through the access page.
	if resp, body := f.post("/admin/access/settings", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "restricted": {"true"}, "requirement": {""}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("restrict: %d %s", resp.StatusCode, body)
	}
	resp, loc := as.authorizeRedirect(as.authorizeParams("openid"))
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc.String(), f.redirect) || loc.Query().Get("error") != "access_denied" {
		t.Fatalf("unassigned user: %d %s", resp.StatusCode, loc)
	}

	// The access test explains the denial, then the grant through the group.
	_, pg := f.page("/admin/access?test_user=" + ann.ID + "&test_app=oidc:" + f.clientID)
	if !strings.Contains(pg, "Denied") || !strings.Contains(pg, "limited to assigned users and groups") {
		t.Fatal("access test does not explain the denial")
	}
	if resp, body := f.post("/admin/access/assign", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "subject": {"group:" + staff}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("assign: %d %s", resp.StatusCode, body)
	}
	f.db.AddGroupMember(ctx, admin.ID, staff, ann.ID, "")
	_, pg = f.page("/admin/access?test_user=" + ann.ID + "&test_app=oidc:" + f.clientID)
	if !strings.Contains(pg, "Allowed") || !strings.Contains(pg, "Member of group Staff.") {
		t.Fatal("access test does not show the group grant")
	}

	// The user page lists the application and the group that grants it.
	_, pg = f.page("/admin/users/" + ann.ID)
	if !strings.Contains(pg, "Example") || !strings.Contains(pg, "Member of group Staff.") {
		t.Fatal("user page lacks the inherited application access")
	}
	if resp, _ := f.page("/admin/users/nobody"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown user page: %d", resp.StatusCode)
	}

	// Ann signs in to the application, then loses access: refresh stops working.
	code := as.authorize("openid offline_access")
	tokenResp, tokens := as.exchange(code)
	if tokenResp.StatusCode != http.StatusOK {
		t.Fatalf("token: %d %v", tokenResp.StatusCode, tokens)
	}
	if resp, body := f.post("/admin/access/unassign", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "subject_kind": {"group"}, "subject_id": {staff}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unassign: %d %s", resp.StatusCode, body)
	}
	resp, body := as.postForm("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}}, true)
	var out map[string]any
	_ = json.Unmarshal([]byte(body), &out)
	if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("refresh after losing access: %d %s", resp.StatusCode, body)
	}

	// A two-factor requirement sends a password-only session to step-up.
	if resp, _ := f.post("/admin/access/settings", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "restricted": {"false"}, "requirement": {"mfa"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("set requirement")
	}
	resp, loc = as.authorizeRedirect(as.authorizeParams("openid"))
	if resp.StatusCode != http.StatusSeeOther || loc.Path != "/step-up" || loc.Query().Get("require") != "mfa" {
		t.Fatalf("mfa requirement: %d %s", resp.StatusCode, loc)
	}
	params := as.authorizeParams("openid")
	params.Set("prompt", "none")
	if _, loc = as.authorizeRedirect(params); loc.Query().Get("error") != "interaction_required" {
		t.Fatalf("prompt=none with an unmet requirement: %s", loc)
	}

	// A passkey requirement hides the authenticator-code form on the step-up page.
	if resp, _ := f.post("/admin/access/settings", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "restricted": {"false"}, "requirement": {"passkey"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("set passkey requirement")
	}
	_, loc = as.authorizeRedirect(as.authorizeParams("openid"))
	_, pg = as.page(loc.RequestURI())
	if !strings.Contains(pg, "confirm your sign-in with a passkey") || strings.Contains(pg, `action="/step-up/totp"`) || !strings.Contains(pg, "No passkey is registered") {
		t.Fatal("passkey step-up page is wrong")
	}
	if !requirementMet(domain.Session{AuthMethod: "passkey", MFAAt: &[]domain.Session{{}}[0].ExpiresAt}, domain.AuthPasskey) {
		t.Error("a passkey session does not meet the passkey requirement")
	}
	if requirementMet(domain.Session{AuthMethod: "totp", MFAAt: &[]domain.Session{{}}[0].ExpiresAt}, domain.AuthPasskey) {
		t.Error("an authenticator code met the passkey requirement")
	}

	// Deletion needs the application's name, and only someone allowed to change it.
	if resp, _ := as.postForm("/admin/access/delete", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "confirm_name": {"Example"}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("ordinary user delete: %d", resp.StatusCode)
	}
	if resp, body := f.post("/admin/access/delete", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "confirm_name": {"Exampl"}}); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "to confirm deletion") {
		t.Errorf("wrong confirmation: %d", resp.StatusCode)
	}
	if resp, _ := f.post("/admin/access/delete", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "confirm_name": {"Example"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if clients, _ := f.db.ListOIDCClients(ctx); len(clients) != 0 {
		t.Fatal("application not deleted")
	}
}

func TestEmailSettingsPage(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "dee", "dee@example.com", "Dee", "dee long password", "")
	grant(t, f, "dee", "users.read", "users.write", "notifications.manage")
	f.login()
	_, pg := f.page("/admin/email")
	if !strings.Contains(pg, "In use: environment") {
		t.Fatal("the page does not say the environment settings are in use")
	}
	if resp, body := f.post("/admin/email", url.Values{"action": {"save"}, "host": {"smtp.relay.example"}, "port": {"99999"}, "from": {"sso@example.com"}, "tls_mode": {"starttls"}}); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "port must be") {
		t.Errorf("bad port: %d", resp.StatusCode)
	}
	if resp, body := f.post("/admin/email", url.Values{"action": {"save"}, "host": {"smtp.relay.example"}, "port": {"465"}, "from": {"sso@example.com"}, "tls_mode": {"tls"}, "username": {"relay"}, "password": {"relay secret"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", resp.StatusCode, body)
	}
	saved, _ := f.db.SMTPSettings(ctx)
	if saved.Host != "smtp.relay.example" || saved.Password != "relay secret" || saved.TLSMode != "tls" {
		t.Fatalf("saved %+v", saved)
	}
	_, pg = f.page("/admin/email")
	if !strings.Contains(pg, "In use: administration interface") || strings.Contains(pg, "relay secret") {
		t.Fatal("page shows the wrong origin or leaks the password")
	}
	// A blank password keeps the saved one.
	f.post("/admin/email", url.Values{"action": {"save"}, "host": {"smtp.relay.example"}, "port": {"465"}, "from": {"sso@example.com"}, "tls_mode": {"tls"}, "username": {"relay"}})
	if saved, _ = f.db.SMTPSettings(ctx); saved.Password != "relay secret" {
		t.Fatal("a blank password cleared the saved one")
	}
	// Only administrators may see or change the relay settings.
	dee := f.asUser("dee", "dee long password")
	if resp, _ := dee.page("/admin/email"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-administrator page: %d", resp.StatusCode)
	}
	if resp, _ := f.post("/admin/email", url.Values{"action": {"clear"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("clear")
	}
	if saved, _ = f.db.SMTPSettings(ctx); saved.Host != "" {
		t.Fatal("settings not cleared")
	}
}

func TestSAMLApplicationAccess(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Example SP", spACS, "persistent", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	sps, _ := f.db.ListSAMLServiceProviders(ctx)
	f.login()
	sso := func() (*http.Response, string) {
		return f.page("/saml/sso?" + url.Values{"SAMLRequest": {authnRequest("_a1", spEntity, spACS, true)}}.Encode())
	}
	if resp, _ := sso(); resp.StatusCode != http.StatusOK {
		t.Fatalf("open provider: %d", resp.StatusCode)
	}
	if err := f.db.SetAppAccessSettings(ctx, admin.ID, domain.AppSAML, sps[0].ID, true, "", ""); err != nil {
		t.Fatal(err)
	}
	if resp, body := sso(); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "do not have access to Example SP") || strings.Contains(body, "SAMLResponse") {
		t.Fatalf("unassigned: %d %s", resp.StatusCode, body)
	}
	if err := f.db.AddAppAssignment(ctx, admin.ID, domain.AppSAML, sps[0].ID, "user", admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetAppAccessSettings(ctx, admin.ID, domain.AppSAML, sps[0].ID, true, domain.AuthMFA, ""); err != nil {
		t.Fatal(err)
	}
	resp, _ := sso()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || loc.Path != "/step-up" || !strings.HasPrefix(loc.Query().Get("next"), "/saml/sso?") {
		t.Fatalf("mfa requirement: %d %s", resp.StatusCode, loc)
	}
}

// Access is managed on the application's own page, and a group that already
// has access is no longer offered in that application's picker.
func TestAccessSectionOnApplicationPage(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateGroup(ctx, admin.ID, "Staff", "", "")
	f.db.CreateGroup(ctx, admin.ID, "Ops", "", "")
	groups, _ := f.db.ListGroups(ctx)
	var staff string
	for _, g := range groups {
		if g.Name == "Staff" {
			staff = g.ID
		}
	}
	f.login()

	_, pg := f.page("/admin/applications")
	if !strings.Contains(pg, `id="oidc-`+f.clientID+`"`) || !strings.Contains(pg, "Open to all users") || !strings.Contains(pg, `action="/admin/access/assign"`) {
		t.Fatal("the application page has no access section")
	}
	if !strings.Contains(pg, `<option value="group:`+staff+`">Staff</option>`) {
		t.Fatal("Staff is not offered before it is assigned")
	}

	resp, body := f.post("/admin/access/assign", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "subject": {"group:" + staff}, "return": {"/admin/applications"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/admin/applications#oidc-"+f.clientID {
		t.Fatalf("assign from the application page: %d %q %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	_, pg = f.page("/admin/applications")
	if strings.Contains(pg, `<option value="group:`+staff+`">Staff</option>`) {
		t.Error("an assigned group is still offered in the picker")
	}
	if !strings.Contains(pg, `<option value="group:`) {
		t.Error("the unassigned groups disappeared from the picker")
	}
	if !strings.Contains(pg, `<form method="post" action="/admin/access/unassign">`) {
		t.Error("the assignment cannot be removed from the application page")
	}

	// Removing it offers it again.
	if resp, _ = f.post("/admin/access/unassign", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "subject_kind": {"group"}, "subject_id": {staff}, "return": {"/admin/applications"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unassign: %d", resp.StatusCode)
	}
	if _, pg = f.page("/admin/applications"); !strings.Contains(pg, `<option value="group:`+staff+`">Staff</option>`) {
		t.Error("a removed group is not offered again")
	}

	// A return address outside the application pages is ignored; a failure comes back with a message.
	if resp, _ = f.post("/admin/access/settings", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "restricted": {"false"}, "return": {"https://evil.example/"}}); resp.Header.Get("Location") != "/admin/access#oidc-"+f.clientID {
		t.Errorf("open redirect: %q", resp.Header.Get("Location"))
	}
	resp, _ = f.post("/admin/access/assign", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "subject": {"group:"}, "return": {"/admin/applications"}})
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), ";"), "Access+not+changed") && !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), ";"), "Access%20not%20changed") {
		t.Errorf("failed change from the application page: %d %v", resp.StatusCode, resp.Header.Values("Set-Cookie"))
	}

	// Proxy applications carry the same section on their own page.
	if err := f.db.CreateProxyApp(ctx, admin.ID, domain.ProxyApp{Name: "Wiki", ExternalURL: "https://wiki.example.com", Mode: "forward", SessionHours: 8}, "https://sso.example.com", ""); err != nil {
		t.Fatal(err)
	}
	if _, pg = f.page("/admin/proxy"); !strings.Contains(pg, `id="proxy-`) || !strings.Contains(pg, `action="/admin/access/settings"`) {
		t.Error("the proxy application page has no access section")
	}

	// The test-access page no longer repeats the per-application controls.
	if _, pg = f.page("/admin/access"); strings.Contains(pg, `action="/admin/access/assign"`) {
		t.Error("the test page still carries per-application assignment forms")
	}
}
