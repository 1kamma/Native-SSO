package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

func (f *oidcFixture) post(path string, values url.Values) (*http.Response, string) {
	f.t.Helper()
	_, pg := f.page("/admin")
	values.Set("csrf", f.hidden(pg, "csrf"))
	return f.postForm(path, values, false)
}

func TestGrantingAdministratorRightsToUsersAndGroups(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	for _, n := range []string{"ben", "cy", "dee", "eve"} { f.db.CreateUser(ctx, admin.ID, n, n+"@example.com", n, n+" original password", "") }
	ids := map[string]string{}
	for _, n := range []string{"ben", "cy", "dee", "eve"} { u, _ := f.db.UserByUsername(ctx, n); ids[n] = u.ID }
	grant(t, f, "dee", "users.read", "users.write", "groups.read", "groups.write") // a delegated admin without administrator rights
	f.login()

	canOpenRoles := func(u *oidcFixture) bool { resp, _ := u.page("/admin/roles"); return resp.StatusCode == http.StatusOK }
	ben := f.asUser("ben", "ben original password")
	if canOpenRoles(ben) { t.Fatal("an ordinary user could open the roles page") }

	// the first administrator promotes ben through the interface
	if resp, _ := f.post("/admin/users/admin", url.Values{"user_id": {ids["ben"]}, "admin": {"true"}}); resp.StatusCode != http.StatusSeeOther { t.Fatalf("promote: %d", resp.StatusCode) }
	if !canOpenRoles(ben) { t.Error("a promoted user has no administrator access") }
	_, usersPage := f.page("/admin")
	if !strings.Contains(usersPage, "Remove administrator") || !strings.Contains(usersPage, "Make administrator") { t.Error("the users page lacks the promote/demote buttons") }

	// users.write alone is not a path to administrator rights
	dee := f.asUser("dee", "dee original password")
	_, pg := dee.page("/admin")
	if strings.Contains(pg, "Make administrator") { t.Error("a non-administrator is offered the promote button") }
	if resp, body := dee.postForm("/admin/users/admin", url.Values{"csrf": {dee.hidden(pg, "csrf")}, "user_id": {ids["dee"]}, "admin": {"true"}}, false); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "only administrators") { t.Errorf("self-promotion by a users.write holder: %d", resp.StatusCode) }
	if u, _ := f.db.UserByUsername(ctx, "dee"); u.IsAdmin { t.Fatal("dee became an administrator") }

	// demotion, and the last-administrator rule
	if resp, _ := f.post("/admin/users/admin", url.Values{"user_id": {ids["ben"]}, "admin": {"false"}}); resp.StatusCode != http.StatusSeeOther { t.Fatalf("demote: %d", resp.StatusCode) }
	if canOpenRoles(ben) { t.Error("a demoted user kept administrator access") }
	if resp, body := f.post("/admin/users/admin", url.Values{"user_id": {admin.ID}, "admin": {"false"}}); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "last active administrator") { t.Errorf("demoting the last administrator: %d", resp.StatusCode) }

	// designate a group of administrators; members, including through nesting, are administrators
	f.db.CreateGroup(ctx, admin.ID, "Operators", "", "")
	f.db.CreateGroup(ctx, admin.ID, "Night shift", "", "")
	groups, _ := f.db.ListGroups(ctx)
	gid := map[string]string{}
	for _, g := range groups { gid[g.Name] = g.ID }
	f.db.AddGroupChild(ctx, admin.ID, gid["Operators"], gid["Night shift"], "")
	cy := f.asUser("cy", "cy original password")
	if resp, _ := f.post("/admin/groups/admin", url.Values{"group_id": {gid["Operators"]}, "admin": {"true"}}); resp.StatusCode != http.StatusSeeOther { t.Fatalf("designate: %d", resp.StatusCode) }
	f.db.AddGroupMember(ctx, admin.ID, gid["Night shift"], ids["cy"], "") // nested: Night shift is inside Operators
	if !canOpenRoles(cy) { t.Error("a member of a child of the administrators group has no administrator access") }
	if cyUser := func() bool { users, _ := f.db.ListUsers(ctx); for _, u := range users { if u.Username == "cy" { return u.AdminViaGroup && !u.IsAdmin } }; return false }(); !cyUser { t.Error("ListUsers does not report administrator-via-group") }
	_, groupsPage := f.page("/admin/groups")
	if !strings.Contains(groupsPage, "administrators") || !strings.Contains(groupsPage, "Stop treating as administrators") { t.Error("the groups page does not show the designation") }
	f.db.RemoveGroupMember(ctx, admin.ID, gid["Night shift"], ids["cy"], "")
	if canOpenRoles(cy) { t.Error("administrator access survived removal from the group") }

	// groups.write is not a way to become an administrator
	_, dpg := dee.page("/admin/groups")
	for name, form := range map[string]struct{ path string; values url.Values }{
		"add self to the administrators group":         {"/admin/groups/members", url.Values{"group_id": {gid["Operators"]}, "user_id": {ids["dee"]}}},
		"add self to a group nested in it":             {"/admin/groups/members", url.Values{"group_id": {gid["Night shift"]}, "user_id": {ids["dee"]}}},
		"nest own group inside the administrators":     {"/admin/groups/children", url.Values{"parent_group_id": {gid["Operators"]}, "child_group_id": {gid["Night shift"]}}},
		"designate a group as administrators":          {"/admin/groups/admin", url.Values{"group_id": {gid["Night shift"]}, "admin": {"true"}}},
	} {
		form.values.Set("csrf", dee.hidden(dpg, "csrf"))
		if resp, _ := dee.postForm(form.path, form.values, false); resp.StatusCode != http.StatusForbidden { t.Errorf("%s: %d", name, resp.StatusCode) }
	}
	if canOpenRoles(dee) { t.Error("dee escalated to administrator") }
	f.db.CreateGroup(ctx, admin.ID, "Book club", "", "")
	groups, _ = f.db.ListGroups(ctx)
	for _, g := range groups { if g.Name == "Book club" { gid["Book club"] = g.ID } }
	if resp, _ := dee.postForm("/admin/groups/members", url.Values{"csrf": {dee.hidden(dpg, "csrf")}, "group_id": {gid["Book club"]}, "user_id": {ids["eve"]}}, false); resp.StatusCode != http.StatusSeeOther { t.Errorf("an ordinary group must stay editable: %d", resp.StatusCode) }

	// revoking the designation removes the access again
	f.db.AddGroupMember(ctx, admin.ID, gid["Operators"], ids["cy"], "")
	if !canOpenRoles(cy) { t.Fatal("direct member of the administrators group lacks access") }
	if err := f.db.SetGroupAdmin(ctx, admin.ID, gid["Operators"], false, ""); err != nil { t.Fatal(err) }
	if canOpenRoles(cy) { t.Error("access survived revoking the designation") }
}

func TestAdministratorsThroughGroupsAreProtectedFromSCIMAndCoveredByPolicies(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "fay", "fay@example.com", "Fay", "fay original password", "")
	fay, _ := f.db.UserByUsername(ctx, "fay")
	f.db.CreateGroup(ctx, admin.ID, "Ops", "", "")
	groups, _ := f.db.ListGroups(ctx)
	f.db.SetGroupAdmin(ctx, admin.ID, groups[0].ID, true, "")
	f.db.AddGroupMember(ctx, admin.ID, groups[0].ID, fay.ID, "")
	token := f.scimToken("idp", "users.read", "users.write", "groups.read", "groups.write")

	if resp, _ := f.scim(token, "PATCH", "/Users/"+fay.ID, `{"Operations":[{"op":"replace","path":"active","value":false}]}`); resp.StatusCode != http.StatusForbidden { t.Errorf("SCIM changed an administrator-through-group: %d", resp.StatusCode) }
	if resp, _ := f.scim(token, "PATCH", "/Groups/"+groups[0].ID, `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+admin.ID+`"}]}]}`); resp.StatusCode != http.StatusForbidden { t.Errorf("SCIM edited the members of an administrators group: %d", resp.StatusCode) }
	if resp, _ := f.scim(token, "DELETE", "/Groups/"+groups[0].ID, ""); resp.StatusCode != http.StatusForbidden { t.Errorf("SCIM deleted an administrators group: %d", resp.StatusCode) }

	// the "administrator" policy subject covers administrators through groups
	if _, err := f.db.CreateAuthenticationPolicy(ctx, admin.ID, domainPolicy("Admins need MFA"), ""); err != nil { t.Fatal(err) }
	if d, _ := f.db.EvaluateAuthenticationPolicy(ctx, fay.ID, "admin"); !d.RequireMFA { t.Error("the administrator policy ignores administrators through groups") }
}

func domainPolicy(name string) domain.AuthenticationPolicy {
	return domain.AuthenticationPolicy{Name: name, Priority: 10, Context: "admin", SubjectKind: "administrator", MaxAgeMinutes: 5}
}
