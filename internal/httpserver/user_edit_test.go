package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

// users.write lets a delegated administrator edit ordinary users, but never an
// administrator's password or profile: that would be a path to taking over the
// administrator account (directly, or by changing the email and recovering it).
func TestUserProfileEditAndAdministratorGuard(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	for _, n := range []string{"dee", "fay"} { f.db.CreateUser(ctx, admin.ID, n, n+"@example.com", n, n+" original password", "") }
	fay, _ := f.db.UserByUsername(ctx, "fay")
	grant(t, f, "dee", "users.read", "users.write")
	f.login()

	_, usersPage := f.page("/admin")
	if !strings.Contains(usersPage, `action="/admin/users/profile"`) { t.Fatal("the users page has no profile editor") }
	if resp, _ := f.post("/admin/users/profile", url.Values{"user_id": {fay.ID}, "display_name": {"Fay Mizrahi"}, "email": {"fay.m@example.com"}}); resp.StatusCode != http.StatusSeeOther { t.Fatalf("administrator edits a profile: %d", resp.StatusCode) }
	if u, _ := f.db.UserByUsername(ctx, "fay"); u.DisplayName != "Fay Mizrahi" || u.Email != "fay.m@example.com" { t.Fatalf("profile not saved: %+v", u) }

	dee := f.asUser("dee", "dee original password")
	_, pg := dee.page("/admin")
	csrf := dee.hidden(pg, "csrf")
	if resp, _ := dee.postForm("/admin/users/profile", url.Values{"csrf": {csrf}, "user_id": {fay.ID}, "display_name": {"Fay"}, "email": {"fay@example.com"}}, false); resp.StatusCode != http.StatusSeeOther { t.Fatalf("delegated edit of an ordinary user: %d", resp.StatusCode) }
	if resp, body := dee.postForm("/admin/users/password", url.Values{"csrf": {csrf}, "user_id": {admin.ID}, "password": {"taken over password"}}, false); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "only administrators") { t.Errorf("delegated reset of an administrator password: %d", resp.StatusCode) }
	if resp, body := dee.postForm("/admin/users/profile", url.Values{"csrf": {csrf}, "user_id": {admin.ID}, "display_name": {"Admin"}, "email": {"dee@example.com"}}, false); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "only administrators") { t.Errorf("delegated email change of an administrator: %d", resp.StatusCode) }
	if _, err := f.db.Authenticate(ctx, "admin", "taken over password"); err == nil { t.Fatal("the administrator password was replaced") }
	if u, _ := f.db.UserByUsername(ctx, "admin"); u.Email == "dee@example.com" { t.Fatal("the administrator email was replaced") }
}

func TestLDAPSourceWriteBackSettingsForm(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	source, err := f.db.CreateLDAPSource(ctx, admin.ID, domain.LDAPSource{Name: "Directory", URL: "ldaps://ldap.example.com:636", BaseDN: "dc=example,dc=com", UserBaseDN: "dc=example,dc=com", GroupBaseDN: "dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member", BindDN: "cn=writer,dc=example,dc=com", BindPassword: "secret"}, "")
	if err != nil { t.Fatal(err) }
	f.login()
	_, pg := f.page("/admin/sources/ldap/" + source.ID)
	if !strings.Contains(pg, `name="write_profile"`) || !strings.Contains(pg, `name="password_write"`) { t.Fatal("the source edit page has no write-back settings") }
	form := url.Values{"csrf": {f.hidden(pg, "csrf")}, "name": {"Directory"}, "url": {source.URL}, "active": {"true"}, "base_dn": {source.BaseDN}, "user_filter": {source.UserFilter}, "group_filter": {source.GroupFilter}, "username_attr": {"uid"}, "email_attr": {"mail"}, "display_name_attr": {"cn"}, "group_name_attr": {"cn"}, "group_member_attr": {"member"}, "bind_dn": {source.BindDN}, "write_profile": {"true"}, "password_write": {"ad"}}
	if resp, body := f.postForm("/admin/sources/ldap/"+source.ID, form, false); resp.StatusCode != http.StatusSeeOther { t.Fatalf("save: %d %s", resp.StatusCode, body) }
	if loaded, _ := f.db.LDAPSource(ctx, source.ID); !loaded.WriteProfile || loaded.PasswordWrite != domain.LDAPPasswordAD || loaded.BindPassword != "secret" { t.Fatalf("write-back settings not saved: %+v", loaded) }
	if _, pg = f.page("/admin/sources/ldap/" + source.ID); !strings.Contains(pg, `value="ad" selected`) { t.Error("the saved password mode is not shown as selected") }
	if _, pg = f.page("/admin/sources"); !strings.Contains(pg, "Write-back: profile password") { t.Error("the sources list does not show write-back") }
	form.Set("password_write", "bogus")
	if resp, _ := f.postForm("/admin/sources/ldap/"+source.ID, form, false); resp.StatusCode == http.StatusSeeOther { t.Error("an unknown password mode was saved") }
}

func TestOwnProfileEditsDisplayNameOnly(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	f.db.CreateUser(ctx, admin.ID, "pat", "pat@example.com", "Pat", "pat original password", "")
	pat := f.asUser("pat", "pat original password")
	_, pg := pat.page("/account/security")
	if !strings.Contains(pg, `action="/account/profile"`) { t.Fatal("no profile section") }
	csrf := pat.hidden(pg, "csrf")
	if resp, _ := pat.postForm("/account/profile", url.Values{"csrf": {"forged"}, "display_name": {"X"}}, false); resp.StatusCode != http.StatusForbidden { t.Errorf("no CSRF: %d", resp.StatusCode) }
	if resp, _ := pat.postForm("/account/profile", url.Values{"csrf": {csrf}, "display_name": {"Pat Cohen"}, "email": {"evil@example.com"}}, false); resp.StatusCode != http.StatusSeeOther { t.Fatalf("save: %d", resp.StatusCode) }
	if u, _ := f.db.UserByUsername(ctx, "pat"); u.DisplayName != "Pat Cohen" || u.Email != "pat@example.com" { t.Fatalf("profile: %+v", u) }
	if resp, _ := pat.postForm("/account/profile", url.Values{"csrf": {csrf}, "display_name": {" "}}, false); resp.StatusCode == http.StatusSeeOther { t.Error("blank display name accepted") }
}
