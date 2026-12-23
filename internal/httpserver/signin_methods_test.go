package httpserver

import (
	"context"
	"encoding/base64"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"

	"nativesso/internal/domain"
)

// An application can accept only some sign-in methods. Here the OIDC client
// accepts only one social source: a password session is sent back to sign in,
// the sign-in page offers only that source, and signing in with it works.
func TestApplicationAcceptsOnlyChosenSignInMethods(t *testing.T) {
	p := newSocialPair(t, true, "")
	f := p.local
	ctx := context.Background()
	f.login()
	method := "social:" + p.source.ID

	resp, _ := f.post("/admin/access/methods", url.Values{"app_kind": {domain.AppOIDC}, "app_id": {f.clientID}, "method": {method}, "return": {"/admin/applications"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save methods: %d", resp.StatusCode)
	}
	if access, err := f.db.AppAccess(ctx, domain.AppOIDC, f.clientID); err != nil || len(access.Methods) != 1 || access.Methods[0] != method {
		t.Fatalf("methods not stored: %#v %v", access.Methods, err)
	}
	_, page := f.page("/admin/applications")
	if !strings.Contains(page, "sign-in: Social: Remote ID") || !strings.Contains(page, `value="`+method+`" checked`) {
		t.Error("applications page does not show the accepted method")
	}

	// A method that does not exist is refused and changes nothing.
	f.post("/admin/access/methods", url.Values{"app_kind": {domain.AppOIDC}, "app_id": {f.clientID}, "method": {"social:missing"}, "return": {"/admin/applications"}})
	if access, _ := f.db.AppAccess(ctx, domain.AppOIDC, f.clientID); len(access.Methods) != 1 {
		t.Errorf("unknown method changed the setting: %#v", access.Methods)
	}

	// The administrator signed in with a password, which this client does not accept.
	params := f.authorizeParams("openid")
	authorizePath := "/oauth2/authorize?" + params.Encode()
	resp, _ = f.page(authorizePath)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || loc == nil || loc.Path != "/login" || loc.Query().Get("app") != "oidc:"+f.clientID || loc.Query().Get("next") != authorizePath {
		t.Fatalf("password session was not sent to sign in again: %d %v", resp.StatusCode, loc)
	}
	_, login := f.page(loc.RequestURI())
	if !strings.Contains(login, "Example accepts only the sign-in methods below") || !strings.Contains(login, "Sign in with Remote ID") {
		t.Errorf("sign-in page does not offer the accepted source:\n%s", login)
	}
	if strings.Contains(login, `name="password"`) || strings.Contains(login, `id="passkey-login"`) {
		t.Error("sign-in page offers methods the application does not accept")
	}

	// Without interaction the client gets an error instead.
	silent := f.authorizeParams("openid")
	silent.Set("prompt", "none")
	if _, errLoc := f.authorizeRedirect(silent); errLoc == nil || errLoc.Query().Get("error") != "login_required" {
		t.Errorf("prompt=none: %v", errLoc)
	}

	// Signing in with the accepted source reaches the consent screen.
	resp, authURL := p.start("/login/social/"+p.source.ID+"?next="+url.QueryEscape(authorizePath), nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("social start: %d", resp.StatusCode)
	}
	resp = p.callback(p.authenticateAtRemote(authURL))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != authorizePath {
		t.Fatalf("social callback: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, page = f.page(authorizePath)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `name="decision"`) {
		t.Fatalf("consent not shown after signing in with the accepted source: %d", resp.StatusCode)
	}

	// SAML applications follow the same rule; a passkey-only application asks for a passkey on the step-up page.
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Payroll", spACS, "email", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	sp, err := f.db.SAMLServiceProviderByEntityID(ctx, spEntity)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.SetAppSignInMethods(ctx, admin.ID, domain.AppSAML, sp.ID, []string{"passkey"}, ""); err != nil {
		t.Fatal(err)
	}
	resp, _ = f.page("/saml/sso?" + url.Values{"SAMLRequest": {authnRequest("_m1", spEntity, spACS, true)}}.Encode())
	loc, _ = url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || loc == nil || loc.Path != "/step-up" || loc.Query().Get("require") != "passkey" {
		t.Fatalf("passkey-only SAML application: %d %v", resp.StatusCode, loc)
	}

	// Clearing every method accepts any sign-in again.
	if err = f.db.SetAppSignInMethods(ctx, admin.ID, domain.AppOIDC, f.clientID, nil, ""); err != nil {
		t.Fatal(err)
	}
	if access, _ := f.db.AppAccess(ctx, domain.AppOIDC, f.clientID); len(access.Methods) != 0 {
		t.Errorf("methods not cleared: %#v", access.Methods)
	}
}

func TestMethodAllowed(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name    string
		session domain.Session
		methods []string
		want    bool
	}{
		{"any method", domain.Session{Source: "password"}, nil, true},
		{"matching source", domain.Session{Source: "ldap:1"}, []string{"passkey", "ldap:1"}, true},
		{"other source", domain.Session{Source: "password"}, []string{"ldap:1"}, false},
		{"passkey sign-in", domain.Session{Source: "passkey", AuthMethod: "passkey", MFAAt: &now}, []string{"passkey"}, true},
		{"passkey step-up", domain.Session{Source: "password", AuthMethod: "passkey", MFAAt: &now}, []string{"passkey"}, true},
		{"authenticator code is not a passkey", domain.Session{Source: "password", AuthMethod: "totp", MFAAt: &now}, []string{"passkey"}, false},
	} {
		if got := methodAllowed(c.session, c.methods); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// SAML applications are managed on the Applications page: several ACS URLs,
// editing, and choosing the attributes an assertion carries.
func TestSAMLApplicationsOnApplicationsPage(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	f.login()
	secondACS := "https://sp.example.com/acs2"

	resp, _ := f.post("/admin/saml", url.Values{"name": {"Payroll"}, "entity_id": {spEntity}, "acs_urls": {spACS + "\n" + secondACS}, "name_id_format": {"email"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register: %d", resp.StatusCode)
	}
	f.publishTestApp("saml")
	sp, err := f.db.SAMLServiceProviderByEntityID(ctx, spEntity)
	if err != nil {
		t.Fatal(err)
	}
	if len(sp.ACSURLs) != 2 || sp.ACSURL != spACS || sp.ACSURLs[1] != secondACS {
		t.Fatalf("ACS URLs: %#v", sp.ACSURLs)
	}
	_, page := f.page("/admin/applications")
	for _, want := range []string{"Payroll", "SAML", "<code>" + spEntity + "</code>", secondACS, `action="/admin/saml/update"`, `action="/admin/saml/attributes"`, `action="/admin/saml"`, `id="saml-` + sp.ID + `"`} {
		if !strings.Contains(page, want) {
			t.Errorf("applications page lacks %q", want)
		}
	}
	_, idp := f.page("/admin/saml")
	if strings.Contains(idp, "Register service provider") || !strings.Contains(idp, "/admin/applications") {
		t.Error("SAML page should point to Applications for service providers")
	}

	// A second provider cannot take the same entity ID.
	resp, page = f.post("/admin/saml", url.Values{"name": {"Copy"}, "entity_id": {spEntity}, "acs_urls": {spACS}, "name_id_format": {"email"}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, "already exists") {
		t.Errorf("duplicate entity ID: %d", resp.StatusCode)
	}

	// Edit: rename, change NameID, keep both ACS URLs with the second as default.
	resp, _ = f.post("/admin/saml/update", url.Values{"id": {sp.ID}, "name": {"Payroll EU"}, "entity_id": {spEntity}, "acs_urls": {secondACS + "\n" + spACS}, "name_id_format": {"persistent"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("update: %d", resp.StatusCode)
	}
	sp, _ = f.db.SAMLServiceProvider(ctx, sp.ID)
	if sp.Name != "Payroll EU" || sp.NameIDFormat != "persistent" || sp.ACSURL != secondACS || len(sp.ACSURLs) != 2 {
		t.Fatalf("after update: %#v", sp)
	}
	resp, page = f.post("/admin/saml/update", url.Values{"id": {sp.ID}, "name": {"Payroll EU"}, "entity_id": {spEntity}, "acs_urls": {"http://evil.example/acs"}, "name_id_format": {"email"}})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, "HTTPS") {
		t.Errorf("plain-HTTP ACS accepted: %d", resp.StatusCode)
	}

	// Released attributes: only the mapped ones.
	for _, m := range [][3]string{{"mail", "email", ""}, {"memberOf", "groups", ""}, {"tenant", "static", "eu-1"}} {
		if resp, _ = f.post("/admin/saml/attributes", url.Values{"id": {sp.ID}, "attribute": {m[0]}, "source": {m[1]}, "value": {m[2]}}); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("mapping %s: %d", m[0], resp.StatusCode)
		}
	}
	if resp, _ = f.post("/admin/saml/attributes", url.Values{"id": {sp.ID}, "attribute": {"bad name"}, "source": {"email"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("attribute name with a space accepted: %d", resp.StatusCode)
	}
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err = f.db.CreateGroup(ctx, admin.ID, "finance", "", ""); err != nil {
		t.Fatal(err)
	}
	groups, _ := f.db.ListGroups(ctx)
	_ = f.db.AddGroupMember(ctx, admin.ID, groups[0].ID, admin.ID, "")

	assertion := func(acs string) (*http.Response, string, *etree.Element) {
		t.Helper()
		resp, body := f.page("/saml/sso?" + url.Values{"SAMLRequest": {authnRequest("_a1", spEntity, acs, true)}, "RelayState": {"r"}}.Encode())
		if resp.StatusCode != http.StatusOK {
			return resp, body, nil
		}
		raw, err := base64.StdEncoding.DecodeString(html.UnescapeString(f.hidden(body, "SAMLResponse")))
		if err != nil {
			t.Fatal(err)
		}
		doc := etree.NewDocument()
		if err = doc.ReadFromBytes(raw); err != nil {
			t.Fatal(err)
		}
		return resp, body, doc.Root()
	}
	resp, body, root := assertion(spACS)
	if root == nil {
		t.Fatalf("SSO to the second registered ACS: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `action="`+spACS+`"`) || root.SelectAttrValue("Destination", "") != spACS {
		t.Error("response not sent to the ACS URL the request named")
	}
	attrs := map[string][]string{}
	for _, a := range root.FindElements("./Assertion/AttributeStatement/Attribute") {
		for _, v := range a.SelectElements("AttributeValue") {
			attrs[a.SelectAttrValue("Name", "")] = append(attrs[a.SelectAttrValue("Name", "")], v.Text())
		}
	}
	if len(attrs) != 3 || attrs["mail"][0] != "admin@example.com" || attrs["memberOf"][0] != "finance" || attrs["tenant"][0] != "eu-1" {
		t.Errorf("released attributes: %#v", attrs)
	}
	if nameID := root.FindElement("./Assertion/Subject/NameID"); nameID == nil || nameID.Text() != admin.ID {
		t.Error("NameID should be the persistent user ID after the edit")
	}

	// No ACS in the request: the default (first) one. An unregistered one is refused.
	if _, body, root = assertion(""); root == nil || root.SelectAttrValue("Destination", "") != secondACS {
		t.Errorf("default ACS not used: %s", body)
	}
	if resp, _, _ = assertion("https://sp.example.com/other"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unregistered ACS: %d", resp.StatusCode)
	}

	// Removing every mapping restores the default attributes.
	for _, name := range []string{"mail", "memberOf", "tenant"} {
		f.post("/admin/saml/attributes", url.Values{"id": {sp.ID}, "action": {"delete"}, "attribute": {name}})
	}
	if _, _, root = assertion(""); root == nil || root.FindElement("./Assertion/AttributeStatement/Attribute[@Name='uid']") == nil {
		t.Error("default attributes not restored")
	}

	// Deleting the application from the Applications page.
	if resp, _ = f.post("/admin/saml/delete", url.Values{"id": {sp.ID}}); resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/admin/applications") {
		t.Fatalf("delete: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, err = f.db.SAMLServiceProvider(ctx, sp.ID); err == nil {
		t.Error("provider still exists")
	}
}
