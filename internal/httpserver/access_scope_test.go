package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// An owner of one application who lacks users.read and groups.read sees only the subjects assigned to it, adds
// others by exact name, and may test access only for users who already hold the application (AZ-10).
func TestAccessPageScopedWithoutDirectoryRead(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	mk := func(name string) string {
		t.Helper()
		if err := f.db.CreateUser(ctx, admin.ID, name, name+"@secret.example", strings.ToUpper(name[:1])+name[1:]+" Display", name+" long password", ""); err != nil {
			t.Fatal(err)
		}
		u, _ := f.db.UserByUsername(ctx, name)
		return u.ID
	}
	mk("owen")
	annID := mk("ann")
	bobID := mk("bob")
	mk("eve")
	mk("reader")
	for _, name := range []string{"Staff", "Hidden-Group", "Added-Group", "Interns"} {
		if err := f.db.CreateGroup(ctx, admin.ID, name, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	groupID := map[string]string{}
	groups, _ := f.db.ListGroups(ctx)
	for _, g := range groups {
		groupID[g.Name] = g.ID
	}
	// ann is a member of Staff through a nested child group.
	if err := f.db.AddGroupChild(ctx, admin.ID, groupID["Staff"], groupID["Interns"], ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.AddGroupMember(ctx, admin.ID, groupID["Interns"], annID, ""); err != nil {
		t.Fatal(err)
	}
	app := "oidc:" + f.clientID
	f.login()
	if resp, body := f.post("/admin/access/settings", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "restricted": {"true"}, "requirement": {""}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("restrict: %d %s", resp.StatusCode, body)
	}
	if resp, body := f.post("/admin/access/assign", url.Values{"app_kind": {"oidc"}, "app_id": {f.clientID}, "subject": {"group:" + groupID["Staff"]}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("assign: %d %s", resp.StatusCode, body)
	}
	grant(t, f, "owen", "applications.read@application:"+f.clientID, "applications.write@application:"+f.clientID)
	grant(t, f, "reader", "applications.read@application:"+f.clientID, "applications.write@application:"+f.clientID, "users.read", "groups.read")

	owen := f.asUser("owen", "owen long password")
	hidden := []string{"bob@secret.example", "Bob Display", "@bob", "eve@secret.example", "Hidden-Group", "Added-Group", "Interns"}
	for _, path := range []string{"/admin/applications", "/admin/access"} {
		resp, pg := owen.page(path)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
		for _, secret := range hidden {
			if strings.Contains(pg, secret) {
				t.Errorf("%s shows %q to an owner without users.read/groups.read", path, secret)
			}
		}
	}
	_, pg := owen.page("/admin/applications")
	if !strings.Contains(pg, "Staff") || !strings.Contains(pg, `name="lookup_name"`) || strings.Contains(pg, `name="subject"`) {
		t.Error("assigned group missing or the exact-name picker is not the only way to add")
	}

	assign := func(who *oidcFixture, values url.Values) (*http.Response, string) {
		values.Set("app_kind", "oidc")
		values.Set("app_id", f.clientID)
		return who.postForm("/admin/access/assign", withCSRF(who, values), false)
	}
	assigned := func(kind, id string) bool {
		acc, err := f.db.AppAccess(ctx, "oidc", f.clientID)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range acc.Assignments {
			if a.SubjectKind == kind && a.SubjectID == id {
				return true
			}
		}
		return false
	}

	// Exact-name add works for a user (case-insensitive) and for a group.
	if resp, body := assign(owen, url.Values{"lookup_kind": {"user"}, "lookup_name": {"BOB"}}); resp.StatusCode != http.StatusSeeOther || !assigned("user", bobID) {
		t.Fatalf("add user by name: %d %s", resp.StatusCode, body)
	}
	if resp, body := assign(owen, url.Values{"lookup_kind": {"group"}, "lookup_name": {"added-group"}}); resp.StatusCode != http.StatusSeeOther || !assigned("group", groupID["Added-Group"]) {
		t.Fatalf("add group by name: %d %s", resp.StatusCode, body)
	}
	// Once assigned, the subject is shown.
	if _, pg = owen.page("/admin/applications"); !strings.Contains(pg, "Added-Group") {
		t.Error("an added group is not shown")
	}
	// A miss, a partial name, a wrong kind and by-id requests all give the same generic answer.
	zedID := mk("zed")
	for name, values := range map[string]url.Values{
		"unknown":   {"lookup_kind": {"user"}, "lookup_name": {"nobody"}},
		"partial":   {"lookup_kind": {"user"}, "lookup_name": {"ev"}},
		"by id":     {"subject": {"user:" + zedID}},
		"by gid":    {"subject": {"group:" + groupID["Hidden-Group"]}},
		"wrongkind": {"lookup_kind": {"group"}, "lookup_name": {"eve"}},
	} {
		resp, body := assign(owen, values)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "no such user or group") {
			t.Errorf("%s: %d, want the generic miss", name, resp.StatusCode)
		}
	}
	if assigned("group", groupID["Hidden-Group"]) || assigned("user", zedID) {
		t.Error("an id assigned a subject the actor may not list")
	}

	// Test access: allowed through a nested group, refused for an outsider and for an unknown id, with one message.
	test := func(who *oidcFixture, user string) string {
		resp, body := who.page("/admin/access?" + url.Values{"test_user": {user}, "test_app": {app}}.Encode())
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("test %q: %d", user, resp.StatusCode)
		}
		return body
	}
	if body := test(owen, "ann"); !strings.Contains(body, "Allowed") || !strings.Contains(body, "Member of group Staff through a nested group.") {
		t.Error("a member of an assigned group cannot be tested")
	}
	if body := test(owen, annID); !strings.Contains(body, "Allowed") {
		t.Error("a bookmarked id for a member cannot be tested")
	}
	outsider, missing := test(owen, "eve"), test(owen, "no-such-id")
	const refusal = "only for users who already have access to this application"
	for name, body := range map[string]string{"outsider": outsider, "missing": missing, "padded": test(owen, "Eve ")} {
		if !strings.Contains(body, refusal) || strings.Contains(body, "Denied") || strings.Contains(body, "Allowed") || strings.Contains(body, "eve@secret.example") {
			t.Errorf("%s test is not refused generically", name)
		}
	}
	if extract(outsider, `<div class="error">`) != extract(missing, `<div class="error">`) {
		t.Error("the refusal differs between an outsider and a missing user")
	}

	// A holder of users.read and groups.read keeps the full lists and full test results.
	reader := f.asUser("reader", "reader long password")
	_, pg = reader.page("/admin/applications")
	for _, want := range []string{"(@eve)", "Hidden-Group", `name="subject"`} {
		if !strings.Contains(pg, want) {
			t.Errorf("holder of users.read/groups.read does not see %q", want)
		}
	}
	if body := test(reader, mk("fay")); !strings.Contains(body, "Denied") || !strings.Contains(body, "not one of them") {
		t.Error("a holder of users.read lost the full test with reasons")
	}

	// Lookups share the connector allowance: a burst of misses ends in a rate-limit answer.
	limited := false
	for i := 0; i < 30 && !limited; i++ {
		_, body := assign(owen, url.Values{"lookup_kind": {"user"}, "lookup_name": {"ghost"}})
		limited = strings.Contains(body, "too many lookups")
	}
	if !limited {
		t.Error("exact-name lookups are not rate limited")
	}
	if body := test(owen, "ann"); !strings.Contains(body, "too many lookups") {
		t.Error("the test lookup is not rate limited")
	}
}

func withCSRF(f *oidcFixture, values url.Values) url.Values {
	_, pg := f.page("/account/security")
	values.Set("csrf", f.hidden(pg, "csrf"))
	return values
}

// extract returns the text of the element that starts at marker, up to its closing tag.
func extract(body, marker string) string {
	i := strings.Index(body, marker)
	if i < 0 {
		return ""
	}
	rest := body[i:]
	if j := strings.Index(rest, "</div>"); j >= 0 {
		return rest[:j]
	}
	return rest
}
