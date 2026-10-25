package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"nativesso/internal/domain"
)

func TestSQLiteIdentityLifecycle(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "nativesso.db"))
	if err != nil { t.Fatal(err) }
	defer database.Close()
	if err = database.Migrate(ctx); err != nil { t.Fatal(err) }
	initialized, err := database.Initialized(ctx)
	if err != nil || initialized { t.Fatalf("unexpected initial state: %v %v", initialized, err) }
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	user, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil || !user.IsAdmin { t.Fatalf("authentication failed: %#v %v", user, err) }
	token, csrf, err := database.CreateSession(ctx, user.ID, time.Hour, "127.0.0.1:1234")
	if err != nil || token == "" || csrf == "" { t.Fatalf("session failed: %v", err) }
	session, err := database.Session(ctx, token)
	if err != nil || session.User.ID != user.ID { t.Fatalf("session lookup failed: %#v %v", session, err) }
	if err = database.CreateUser(ctx, user.ID, "alice", "alice@example.com", "Alice", "another secure password", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	users, err := database.ListUsers(ctx)
	if err != nil || len(users) != 2 { t.Fatalf("users: %#v %v", users, err) }
}

func TestSQLiteLDAPSettings(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "ldap-settings.db"))
	if err != nil { t.Fatal(err) }
	defer database.Close()
	if err = database.Migrate(ctx); err != nil { t.Fatal(err) }
	defaults := domain.LDAPSettings{ListenAddress: "127.0.0.1:1389", BaseDN: "dc=default,dc=test", SearchLimit: 1000}
	settings, err := database.LDAPSettings(ctx, defaults)
	if err != nil || settings.BaseDN != defaults.BaseDN { t.Fatalf("defaults: %#v %v", settings, err) }
	settings = domain.LDAPSettings{ListenAddress: "127.0.0.1:1636", BaseDN: "dc=example,dc=com", TLSCertFile: "/cert", TLSKeyFile: "/key", SearchLimit: 250}
	if err = database.UpdateLDAPSettings(ctx, "", settings, "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	loaded, err := database.LDAPSettings(ctx, defaults)
	if err != nil || loaded != settings { t.Fatalf("loaded: %#v %v", loaded, err) }
}

func TestSQLiteRADIUSConfiguration(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "radius-settings.db"))
	if err != nil { t.Fatal(err) }
	defer database.Close()
	if err = database.Migrate(ctx); err != nil { t.Fatal(err) }
	defaults := domain.RADIUSSettings{ListenAddress: "127.0.0.1:1812"}
	settings, err := database.RADIUSSettings(ctx, defaults)
	if err != nil || settings != defaults { t.Fatalf("defaults: %#v %v", settings, err) }
	settings.ListenAddress = "0.0.0.0:1812"
	if err = database.UpdateRADIUSSettings(ctx, "", settings, "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	client, secret, err := database.CreateRADIUSClient(ctx, "", "Core switch", "192.0.2.10/32", true, true, "127.0.0.1:1234")
	if err != nil || len(secret) < 16 { t.Fatalf("client: %#v %q %v", client, secret, err) }
	active, err := database.ActiveRADIUSClients(ctx)
	if err != nil || len(active) != 1 || active[0].Secret != secret { t.Fatalf("active: %#v %v", active, err) }
	if err = database.SetRADIUSClientActive(ctx, "", client.ID, false, "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	active, err = database.ActiveRADIUSClients(ctx)
	if err != nil || len(active) != 0 { t.Fatalf("disabled client remained active: %#v %v", active, err) }
}

func TestSQLiteLDAPSourceConfiguration(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "ldap-source.db"))
	if err != nil { t.Fatal(err) }
	defer database.Close()
	if err = database.Migrate(ctx); err != nil { t.Fatal(err) }
	source := domain.LDAPSource{Name: "Directory", URL: "ldaps://ldap.example.com:636", BaseDN: "dc=example,dc=com", UserBaseDN: "ou=users,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member", BindDN: "cn=reader", BindPassword: "secret", CAPEM: "certificate"}
	created, err := database.CreateLDAPSource(ctx, "", source, "127.0.0.1:1234")
	if err != nil { t.Fatal(err) }
	loaded, err := database.LDAPSource(ctx, created.ID)
	if err != nil || loaded.BindPassword != "secret" { t.Fatalf("loaded source: %#v %v", loaded, err) }
	loaded.Name, loaded.URL, loaded.UserFilter = "Updated directory", "ldaps://directory.example.com:636", "(objectClass=person)"
	if err = database.UpdateLDAPSource(ctx, "", loaded, "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	loaded, err = database.LDAPSource(ctx, created.ID)
	if err != nil || loaded.Name != "Updated directory" || loaded.BindPassword != "secret" { t.Fatalf("updated source: %#v %v", loaded, err) }
	if err = database.RecordLDAPSourceInspection(ctx, "", created.ID, 12, 3, "ok", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	sources, err := database.ListLDAPSources(ctx)
	if err != nil || len(sources) != 1 || sources[0].LastUserCount != 12 || sources[0].BindPassword != "" { t.Fatalf("sources: %#v %v", sources, err) }
	snapshot := domain.ExternalLDAPSnapshot{
		Users: []domain.ExternalLDAPUser{{DN: "uid=alice,ou=users,dc=example,dc=com", Username: "alice", Email: "alice@example.com", DisplayName: "Alice"}, {DN: "uid=bob,ou=users,dc=example,dc=com", Username: "bob", DisplayName: "Bob"}},
		Groups: []domain.ExternalLDAPGroup{{DN: "cn=staff,ou=groups,dc=example,dc=com", Name: "Staff", Members: []string{"uid=alice,ou=users,dc=example,dc=com", "bob"}}},
	}
	if err = database.SyncLDAPSource(ctx, "", created.ID, snapshot, "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	users, err := database.ListUsers(ctx); if err != nil || len(users) != 2 { t.Fatalf("synced users: %#v %v", users, err) }
	groups, err := database.ListGroups(ctx); if err != nil || len(groups) != 1 || groups[0].MemberCount != 2 { t.Fatalf("synced groups: %#v %v", groups, err) }
	snapshot.Users = snapshot.Users[:1]
	if err = database.SyncLDAPSource(ctx, "", created.ID, snapshot, "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	users, err = database.ListUsers(ctx); if err != nil { t.Fatal(err) }
	for _, user := range users { if user.Username == "bob" && user.Active { t.Fatal("stale external user remained active") } }
}

func TestSQLiteOIDCLifecycle(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "oidc.db"))
	if err != nil { t.Fatal(err) }
	defer database.Close()
	if err = database.Migrate(ctx); err != nil { t.Fatal(err) }
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	admin, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil { t.Fatal(err) }
	client, secret, err := database.CreateOIDCClient(ctx, admin.ID, "Example", []string{"https://client.example/callback"}, true, "127.0.0.1:1234")
	if err != nil || secret == "" { t.Fatalf("create client: %#v %q %v", client, secret, err) }
	if _, err = database.AuthenticateOIDCClient(ctx, client.ID, secret); err != nil { t.Fatal(err) }
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	code, err := database.CreateAuthorizationCode(ctx, admin.ID, client.ID, client.RedirectURIs[0], "openid profile offline_access", "nonce", challenge)
	if err != nil { t.Fatal(err) }
	if _, err = database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], "wrong-verifier-that-is-at-least-forty-three-characters"); err == nil { t.Fatal("accepted invalid verifier") }
	grant, err := database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], verifier)
	if err != nil || grant.User.ID != admin.ID { t.Fatalf("consume code: %#v %v", grant, err) }
	if _, err = database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], verifier); err == nil { t.Fatal("authorization code was reusable") }
	access, refresh, err := database.IssueOIDCTokens(ctx, admin.ID, client.ID, grant.Scope)
	if err != nil { t.Fatal(err) }
	user, scope, err := database.UserByAccessToken(ctx, access)
	if err != nil || user.ID != admin.ID || scope != "openid profile offline_access" { t.Fatalf("access token: %#v %q %v", user, scope, err) }
	rotated, nextAccess, nextRefresh, err := database.RotateRefreshToken(ctx, refresh, client.ID)
	if err != nil || rotated.User.ID != admin.ID || nextAccess == "" || nextRefresh == "" { t.Fatalf("rotate: %#v %v", rotated, err) }
	if _, _, _, err = database.RotateRefreshToken(ctx, refresh, client.ID); err == nil { t.Fatal("refresh token was reusable") }
	key, kid, err := database.SigningKey(ctx)
	if err != nil || key == nil || kid == "" { t.Fatalf("signing key: %q %v", kid, err) }
	key2, kid2, err := database.SigningKey(ctx)
	if err != nil || kid2 != kid || key2.N.Cmp(key.N) != 0 { t.Fatal("signing key was not stable") }
}

func TestSQLiteNestedGroupsRBACAndServiceAccounts(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "file:"+filepath.Join(t.TempDir(), "directory.db"))
	if err != nil { t.Fatal(err) }
	defer database.Close()
	if err = database.Migrate(ctx); err != nil { t.Fatal(err) }
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	admin, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil { t.Fatal(err) }
	if err = database.CreateUser(ctx, admin.ID, "alice", "alice@example.com", "Alice", "another secure password", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	users, err := database.ListUsers(ctx)
	if err != nil { t.Fatal(err) }
	var alice domain.User
	for _, user := range users { if user.Username == "alice" { alice = user } }
	if alice.ID == "" { t.Fatal("alice not found") }
	if err = database.CreateGroup(ctx, admin.ID, "Engineering", "Parent group", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	if err = database.CreateGroup(ctx, admin.ID, "Platform", "Child group", "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	groups, err := database.ListGroups(ctx)
	if err != nil { t.Fatal(err) }
	groupIDs := map[string]string{}
	for _, group := range groups { groupIDs[group.Name] = group.ID }
	if err = database.AddGroupMember(ctx, admin.ID, groupIDs["Platform"], alice.ID, "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	if err = database.AddGroupChild(ctx, admin.ID, groupIDs["Engineering"], groupIDs["Platform"], "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	if err = database.AddGroupChild(ctx, admin.ID, groupIDs["Platform"], groupIDs["Engineering"], "127.0.0.1:1234"); err == nil { t.Fatal("accepted a group cycle") }
	if err = database.CreateRole(ctx, admin.ID, "Directory readers", "Read directory", []string{"users.read", "groups.read", "unknown"}, "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	roles, err := database.ListRoles(ctx)
	if err != nil || len(roles) != 1 { t.Fatalf("roles: %#v %v", roles, err) }
	if err = database.AssignRole(ctx, admin.ID, roles[0].ID, "group", groupIDs["Engineering"], "127.0.0.1:1234"); err != nil { t.Fatal(err) }
	allowed, err := database.HasPermission(ctx, alice.ID, "users.read")
	if err != nil || !allowed { t.Fatalf("inherited permission: %v %v", allowed, err) }
	allowed, err = database.HasPermission(ctx, alice.ID, "users.write")
	if err != nil || allowed { t.Fatalf("unexpected permission: %v %v", allowed, err) }
	account, token, err := database.CreateServiceAccount(ctx, admin.ID, "backup", roles[0].ID, "127.0.0.1:1234")
	if err != nil || token == "" { t.Fatalf("service account: %#v %v", account, err) }
	principal, permissions, err := database.ServiceAccountByToken(ctx, token)
	if err != nil || principal.ID != account.ID || len(permissions) != 2 { t.Fatalf("service authentication: %#v %#v %v", principal, permissions, err) }
	events, err := database.ListAuditEvents(ctx, 100)
	if err != nil || len(events) < 6 { t.Fatalf("audit events: %d %v", len(events), err) }
}
