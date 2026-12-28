package store

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"nativesso/internal/keys"
	"strings"
	"testing"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/mfa"
)

func TestSQLiteIdentityLifecycle(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	initialized, err := database.Initialized(ctx)
	if err != nil || initialized {
		t.Fatalf("unexpected initial state: %v %v", initialized, err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	user, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil || !user.IsAdmin {
		t.Fatalf("authentication failed: %#v %v", user, err)
	}
	token, csrf, err := database.CreateSession(ctx, user.ID, time.Hour, "127.0.0.1:1234")
	if err != nil || token == "" || csrf == "" {
		t.Fatalf("session failed: %v", err)
	}
	session, err := database.Session(ctx, token)
	if err != nil || session.User.ID != user.ID {
		t.Fatalf("session lookup failed: %#v %v", session, err)
	}
	if err = database.CreateUser(ctx, user.ID, "alice", "alice@example.com", "Alice", "another secure password", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	users, err := database.ListUsers(ctx)
	if err != nil || len(users) != 2 {
		t.Fatalf("users: %#v %v", users, err)
	}
}

func TestSQLiteTOTPRecoveryAndLoginChallenge(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef"))
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	admin, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := database.BeginTOTPEnrollment(ctx, admin.ID, "127.0.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	activationCode := mfa.Code(secret, time.Now().UTC())
	recovery, err := database.ActivateTOTP(ctx, admin.ID, activationCode, "127.0.0.1:1234")
	if err != nil || len(recovery) != 10 {
		t.Fatalf("activation: %#v %v", recovery, err)
	}
	status, err := database.MFAStatus(ctx, admin.ID)
	if err != nil || !status.Enabled || status.RecoveryCodes != 10 {
		t.Fatalf("status: %#v %v", status, err)
	}
	if err = database.VerifySecondFactor(ctx, admin.ID, activationCode); err == nil {
		t.Fatal("reused enrollment TOTP code")
	}
	if err = database.VerifySecondFactor(ctx, admin.ID, recovery[0]); err != nil {
		t.Fatal(err)
	}
	if err = database.VerifySecondFactor(ctx, admin.ID, recovery[0]); err == nil {
		t.Fatal("reused recovery code")
	}
	// The challenge remembers how the first factor was given, for the session opened after it.
	challenge, err := database.CreateMFAChallenge(ctx, admin.ID, "/admin", "social:abc", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verified, next, source, err := database.CompleteMFAChallenge(ctx, challenge, recovery[1], "127.0.0.1:1234")
	if err != nil || verified.ID != admin.ID || next != "/admin" || source != "social:abc" {
		t.Fatalf("challenge: %#v %q %q %v", verified, next, source, err)
	}
	token, _, err := database.CreateSourcedSession(ctx, admin.ID, time.Hour, "", "totp", source, true)
	if err != nil {
		t.Fatal(err)
	}
	if session, sessionErr := database.Session(ctx, token); sessionErr != nil || session.Source != "social:abc" || session.AuthMethod != "totp" || session.MFAAt == nil {
		t.Fatalf("session: %#v %v", session, sessionErr)
	}
	if token, _, err = database.CreateAssuredSession(ctx, admin.ID, time.Hour, "", "passkey"); err != nil {
		t.Fatal(err)
	}
	if session, sessionErr := database.Session(ctx, token); sessionErr != nil || session.Source != "passkey" {
		t.Fatalf("passkey session: %#v %v", session, sessionErr)
	}
	if _, _, _, err = database.CompleteMFAChallenge(ctx, challenge, recovery[2], "127.0.0.1:1234"); err == nil {
		t.Fatal("reused login challenge")
	}
	_, mfaToken, err := database.CreateUserAPIToken(ctx, admin.ID, "", time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.DisableMFA(ctx, admin.ID, recovery[2], "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.UserByAPIToken(ctx, mfaToken); err == nil {
		t.Error("a personal API token survived turning multifactor authentication off")
	}
	status, err = database.MFAStatus(ctx, admin.ID)
	if err != nil || status.Enabled {
		t.Fatalf("disabled status: %#v %v", status, err)
	}
}

func TestSQLitePasskeyCredentialAndChallengeLifecycle(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "passkey-admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	admin, err := database.Authenticate(ctx, "passkey-admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := database.CreatePasskeyChallenge(ctx, admin.ID, "registration", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	owner, next, err := database.PasskeyChallenge(ctx, challenge, "registration")
	if err != nil || owner.ID != admin.ID || next != "" {
		t.Fatalf("challenge owner=%#v next=%q err=%v", owner, next, err)
	}
	credential := domain.PasskeyCredential{ID: "credential-id", UserID: admin.ID, Name: "Laptop", PublicKey: []byte{1, 2, 3}, Algorithm: -7, SignCount: 1, Transports: "internal"}
	if err = database.CreatePasskeyCredential(ctx, admin.ID, credential, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	if err = database.DeletePasskeyChallenge(ctx, challenge); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.PasskeyChallenge(ctx, challenge, "registration"); err == nil {
		t.Fatal("reused registration challenge")
	}
	status, err := database.MFAStatus(ctx, admin.ID)
	if err != nil || status.Passkeys != 1 {
		t.Fatalf("status=%#v err=%v", status, err)
	}
	user, credentials, err := database.PasskeyLoginUser(ctx, "passkey-admin")
	if err != nil || user.ID != admin.ID || len(credentials) != 1 {
		t.Fatalf("login user=%#v credentials=%#v err=%v", user, credentials, err)
	}
	if err = database.UpdatePasskeyUse(ctx, admin.ID, credential.ID, 2, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	if err = database.UpdatePasskeyUse(ctx, admin.ID, credential.ID, 2, "127.0.0.1:1234"); err == nil {
		t.Fatal("accepted repeated nonzero counter")
	}
	if err = database.DeletePasskeyCredential(ctx, admin.ID, credential.ID, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	status, err = database.MFAStatus(ctx, admin.ID)
	if err != nil || status.Passkeys != 0 {
		t.Fatalf("status after delete=%#v err=%v", status, err)
	}
}

func TestSQLiteAuthenticationPoliciesAndSessionAssurance(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "policy-admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	admin, err := database.Authenticate(ctx, "policy-admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	weakToken, _, err := database.CreateSession(ctx, admin.ID, time.Hour, "127.0.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	weak, err := database.Session(ctx, weakToken)
	if err != nil || weak.AuthMethod != "password" || weak.AuthenticatedAt.IsZero() || weak.MFAAt != nil {
		t.Fatalf("weak session=%#v err=%v", weak, err)
	}
	if err = database.MarkSessionMFA(ctx, weakToken, "totp", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	stepped, err := database.Session(ctx, weakToken)
	if err != nil || stepped.MFAAt == nil || stepped.AuthMethod != "totp" {
		t.Fatalf("stepped session=%#v err=%v", stepped, err)
	}
	strongToken, _, err := database.CreateAssuredSession(ctx, admin.ID, time.Hour, "127.0.0.1:1234", "passkey")
	if err != nil {
		t.Fatal(err)
	}
	strong, err := database.Session(ctx, strongToken)
	if err != nil || strong.AuthenticatedAt.IsZero() || strong.MFAAt == nil || strong.AuthMethod != "passkey" {
		t.Fatalf("strong session=%#v err=%v", strong, err)
	}
	created, err := database.CreateAuthenticationPolicy(ctx, admin.ID, domain.AuthenticationPolicy{Name: "Protect administrators", Priority: 10, Context: "admin", SubjectKind: "administrator", MaxAgeMinutes: 5}, "127.0.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	decision, err := database.EvaluateAuthenticationPolicy(ctx, admin.ID, "admin")
	if err != nil || !decision.RequireMFA || decision.MaxAgeMinutes != 5 {
		t.Fatalf("decision=%#v err=%v", decision, err)
	}
	if err = database.SetAuthenticationPolicyActive(ctx, admin.ID, created.ID, false, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	decision, err = database.EvaluateAuthenticationPolicy(ctx, admin.ID, "admin")
	if err != nil || decision.RequireMFA {
		t.Fatalf("disabled decision=%#v err=%v", decision, err)
	}
	if _, err = database.CreateAuthenticationPolicy(ctx, admin.ID, domain.AuthenticationPolicy{Name: "Unknown permission", Priority: 10, Context: "admin", SubjectKind: "permission", SubjectValue: "unknown", MaxAgeMinutes: 5}, "127.0.0.1:1234"); err == nil {
		t.Fatal("accepted unknown permission")
	}
}

func TestPostgresTOTPRecoveryAndLoginChallenge(t *testing.T) {
	ctx := context.Background()
	database := pgStore(t)
	var err error
	database.SetEncryptionKey([]byte("0123456789abcdef0123456789abcdef"))
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "postgres-admin", "admin@example.com", "PostgreSQL Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	admin, err := database.Authenticate(ctx, "postgres-admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := database.BeginTOTPEnrollment(ctx, admin.ID, "127.0.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := database.ActivateTOTP(ctx, admin.ID, mfa.Code(secret, time.Now().UTC()), "127.0.0.1:1234")
	if err != nil || len(recovery) != 10 {
		t.Fatalf("activation: %#v %v", recovery, err)
	}
	challenge, err := database.CreateMFAChallenge(ctx, admin.ID, "/admin", "password", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verified, next, _, err := database.CompleteMFAChallenge(ctx, challenge, recovery[0], "127.0.0.1:1234")
	if err != nil || verified.ID != admin.ID || next != "/admin" {
		t.Fatalf("challenge: %#v %q %v", verified, next, err)
	}
	status, err := database.MFAStatus(ctx, admin.ID)
	if err != nil || !status.Enabled || status.RecoveryCodes != 9 {
		t.Fatalf("status: %#v %v", status, err)
	}
}

func TestSQLiteLDAPSettings(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	defaults := domain.LDAPSettings{ListenAddress: "127.0.0.1:1389", BaseDN: "dc=default,dc=test", SearchLimit: 1000}
	settings, err := database.LDAPSettings(ctx, defaults)
	if err != nil || settings.BaseDN != defaults.BaseDN {
		t.Fatalf("defaults: %#v %v", settings, err)
	}
	settings = domain.LDAPSettings{ListenAddress: "127.0.0.1:1636", BaseDN: "dc=example,dc=com", TLSCertFile: "/cert", TLSKeyFile: "/key", TLSMode: "ldaps", SearchLimit: 250, Compat: "standard"}
	if err = database.UpdateLDAPSettings(ctx, "", settings, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	loaded, err := database.LDAPSettings(ctx, defaults)
	if err != nil || loaded != settings {
		t.Fatalf("loaded: %#v %v", loaded, err)
	}
}

func TestSQLiteRADIUSConfiguration(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	defaults := domain.RADIUSSettings{ListenAddress: "127.0.0.1:1812"}
	settings, err := database.RADIUSSettings(ctx, defaults)
	if err != nil || settings != defaults {
		t.Fatalf("defaults: %#v %v", settings, err)
	}
	settings.ListenAddress = "0.0.0.0:1812"
	if err = database.UpdateRADIUSSettings(ctx, "", settings, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	client, secret, err := database.CreateRADIUSClient(ctx, "", "Core switch", "192.0.2.10/32", true, true, "127.0.0.1:1234")
	if err != nil || len(secret) < 16 {
		t.Fatalf("client: %#v %q %v", client, secret, err)
	}
	active, err := database.ActiveRADIUSClients(ctx)
	if err != nil || len(active) != 1 || active[0].Secret != secret {
		t.Fatalf("active: %#v %v", active, err)
	}
	if err = database.SetRADIUSClientActive(ctx, "", client.ID, false, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	active, err = database.ActiveRADIUSClients(ctx)
	if err != nil || len(active) != 0 {
		t.Fatalf("disabled client remained active: %#v %v", active, err)
	}
}

func TestSQLiteLDAPSourceConfiguration(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	source := domain.LDAPSource{Name: "Directory", URL: "ldaps://ldap.example.com:636", BaseDN: "dc=example,dc=com", UserBaseDN: "ou=users,dc=example,dc=com", GroupBaseDN: "ou=groups,dc=example,dc=com", UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", GroupMemberAttr: "member", BindDN: "cn=reader", BindPassword: "secret", CAPEM: "certificate", SyncIntervalMinutes: 5}
	created, err := database.CreateLDAPSource(ctx, "", source, "127.0.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := database.LDAPSource(ctx, created.ID)
	if err != nil || loaded.BindPassword != "secret" {
		t.Fatalf("loaded source: %#v %v", loaded, err)
	}
	loaded.Name, loaded.URL, loaded.UserFilter = "Updated directory", "ldaps://directory.example.com:636", "(objectClass=person)"
	if err = database.UpdateLDAPSource(ctx, "", loaded, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	loaded, err = database.LDAPSource(ctx, created.ID)
	if err != nil || loaded.Name != "Updated directory" || loaded.BindPassword != "secret" {
		t.Fatalf("updated source: %#v %v", loaded, err)
	}
	if err = database.RecordLDAPSourceInspection(ctx, "", created.ID, 12, 3, "ok", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	sources, err := database.ListLDAPSources(ctx)
	if err != nil || len(sources) != 1 || sources[0].LastUserCount != 12 || sources[0].BindPassword != "" || sources[0].SyncIntervalMinutes != 5 {
		t.Fatalf("sources: %#v %v", sources, err)
	}
	claimed, err := database.ClaimDueLDAPSource(ctx, "test-worker", time.Minute)
	if err != nil || claimed.ID != created.ID || claimed.BindPassword != "secret" {
		t.Fatalf("scheduled claim: %#v %v", claimed, err)
	}
	if err = database.FinishLDAPSourceSync(ctx, "test-worker", created.ID, true, 12, 3, "scheduled sync succeeded"); err != nil {
		t.Fatal(err)
	}
	snapshot := domain.ExternalLDAPSnapshot{
		Users:  []domain.ExternalLDAPUser{{DN: "uid=alice,ou=users,dc=example,dc=com", Username: "alice", Email: "alice@example.com", DisplayName: "Alice"}, {DN: "uid=bob,ou=users,dc=example,dc=com", Username: "bob", DisplayName: "Bob"}},
		Groups: []domain.ExternalLDAPGroup{{DN: "cn=staff,ou=groups,dc=example,dc=com", Name: "Staff", Members: []string{"uid=alice,ou=users,dc=example,dc=com", "bob"}}},
	}
	if err = database.SyncLDAPSource(ctx, "", created.ID, snapshot, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	users, err := database.ListUsers(ctx)
	if err != nil || len(users) != 2 {
		t.Fatalf("synced users: %#v %v", users, err)
	}
	groups, err := database.ListGroups(ctx)
	if err != nil || len(groups) != 1 || groups[0].MemberCount != 2 {
		t.Fatalf("synced groups: %#v %v", groups, err)
	}
	snapshot.Users = snapshot.Users[:1]
	if err = database.SyncLDAPSource(ctx, "", created.ID, snapshot, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	users, err = database.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range users {
		if user.Username == "bob" && user.Active {
			t.Fatal("stale external user remained active")
		}
	}
}

func TestSQLiteLDAPNestedGroupSynchronizationRejectsCycles(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	source := domain.LDAPSource{Name: "Nested", URL: "ldaps://ldap.example.com:636", BaseDN: "dc=example,dc=com", UserBaseDN: "dc=example,dc=com", GroupBaseDN: "dc=example,dc=com", UserFilter: "(objectClass=person)", GroupFilter: "(objectClass=groupOfNames)", UsernameAttr: "uid", GroupNameAttr: "cn", GroupMemberAttr: "member"}
	created, err := database.CreateLDAPSource(ctx, "", source, "127.0.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	staffDN, allDN := "cn=staff,dc=example,dc=com", "cn=all,dc=example,dc=com"
	snapshot := domain.ExternalLDAPSnapshot{
		Users:  []domain.ExternalLDAPUser{{DN: "uid=alice,dc=example,dc=com", Username: "alice", DisplayName: "Alice"}},
		Groups: []domain.ExternalLDAPGroup{{DN: staffDN, Name: "Staff", Members: []string{"uid=alice,dc=example,dc=com"}}, {DN: allDN, Name: "All", Members: []string{staffDN}}},
	}
	if err = database.SyncLDAPSource(ctx, "", created.ID, snapshot, "worker"); err != nil {
		t.Fatal(err)
	}
	groups, err := database.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var all domain.Group
	for _, group := range groups {
		if group.Name == "All" {
			all = group
		}
	}
	if all.ChildCount != 1 {
		t.Fatalf("nested group count: %#v", all)
	}
	// a group listing itself (the groupOfNames placeholder) is harmless and must not fail the sync
	snapshot.Groups[0].Members = append(snapshot.Groups[0].Members, staffDN)
	snapshot.Groups[1].Members = append(snapshot.Groups[1].Members, allDN)
	if err = database.SyncLDAPSource(ctx, "", created.ID, snapshot, "worker"); err != nil {
		t.Fatalf("self-membership failed the sync: %v", err)
	}
	groups, _ = database.ListGroups(ctx)
	for _, group := range groups {
		if group.Name == "All" && group.ChildCount != 1 {
			t.Fatalf("self-membership changed the nesting: %#v", group)
		}
	}
	// a real cycle is still refused, and the message names the loop
	snapshot.Groups[0].Members = append(snapshot.Groups[0].Members, allDN)
	err = database.SyncLDAPSource(ctx, "", created.ID, snapshot, "worker")
	if err == nil || !strings.Contains(err.Error(), "cycle") || !strings.Contains(err.Error(), "->") {
		t.Fatalf("a nested LDAP group cycle must be refused with the loop shown: %v", err)
	}
}

func TestSQLiteExternalRADIUSSourceConfiguration(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	source := domain.RADIUSSource{Name: "Upstream", Server: "radius.example.com:1812", Secret: "a-long-shared-secret", TimeoutSecs: 5, JITProvision: true}
	created, err := database.CreateRADIUSSource(ctx, "", source, "127.0.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	sources, err := database.ListRADIUSSources(ctx)
	if err != nil || len(sources) != 1 || sources[0].Secret != "" {
		t.Fatalf("sources: %#v %v", sources, err)
	}
	created.Server, created.Active = "radius2.example.com:1812", false
	if err = database.UpdateRADIUSSource(ctx, "", created, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	loaded, err := database.RADIUSSource(ctx, created.ID)
	if err != nil || loaded.Server != created.Server || loaded.Active {
		t.Fatalf("updated source: %#v %v", loaded, err)
	}
	if err = database.CreateUser(ctx, "", "linked-user", "", "Linked User", "local password value", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	allUsers, err := database.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var linkedUserID string
	for _, candidate := range allUsers {
		if candidate.Username == "linked-user" {
			linkedUserID = candidate.ID
		}
	}
	if err = database.LinkRADIUSUser(ctx, "", created.ID, linkedUserID, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	linkedExisting, err := database.ExternalRADIUSSourceForUser(ctx, linkedUserID)
	if err != nil || linkedExisting.ID != created.ID {
		t.Fatalf("linked existing user: %#v %v", linkedExisting, err)
	}
	if _, err = database.Authenticate(ctx, "linked-user", "local password value"); err == nil {
		t.Fatal("RADIUS-linked user authenticated with old local password")
	}
	user, err := database.ProvisionRADIUSUser(ctx, created.ID, "radius-user")
	if err != nil || user.ID == "" {
		t.Fatalf("provision: %#v %v", user, err)
	}
	linked, err := database.ExternalRADIUSSourceForUser(ctx, user.ID)
	if err != nil || linked.ID != created.ID {
		t.Fatalf("linked source: %#v %v", linked, err)
	}
	if _, err = database.Authenticate(ctx, "radius-user", "not-a-real-user-password"); err == nil {
		t.Fatal("external user authenticated with internal placeholder password")
	}
}

func TestSQLiteOIDCLifecycle(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	admin, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	client, secret, err := database.CreateOIDCClient(ctx, admin.ID, "Example", []string{"https://client.example/callback"}, true, "127.0.0.1:1234")
	if err != nil || secret == "" {
		t.Fatalf("create client: %#v %q %v", client, secret, err)
	}
	if _, err = database.AuthenticateOIDCClient(ctx, client.ID, secret); err != nil {
		t.Fatal(err)
	}
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	code, err := database.CreateAuthorizationCode(ctx, admin.ID, client.ID, client.RedirectURIs[0], "openid profile offline_access", "nonce", challenge, time.Unix(1_700_000_000, 0), domain.Assurance{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], "wrong-verifier-that-is-at-least-forty-three-characters"); err == nil {
		t.Fatal("accepted invalid verifier")
	}
	grant, err := database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], verifier)
	if err != nil || grant.User.ID != admin.ID {
		t.Fatalf("consume code: %#v %v", grant, err)
	}
	if grant.AuthTime.Unix() != 1_700_000_000 {
		t.Fatalf("auth_time not preserved: %v", grant.AuthTime)
	}
	if _, err = database.ConsumeAuthorizationCode(ctx, code, client.ID, client.RedirectURIs[0], verifier); err == nil {
		t.Fatal("authorization code was reusable")
	}
	access, refresh, err := database.IssueOIDCTokens(ctx, admin.ID, client.ID, grant.Scope, time.Unix(1_700_000_000, 0), domain.Assurance{})
	if err != nil {
		t.Fatal(err)
	}
	user, scope, err := database.UserByAccessToken(ctx, access)
	if err != nil || user.ID != admin.ID || scope != "openid profile offline_access" {
		t.Fatalf("access token: %#v %q %v", user, scope, err)
	}
	rotated, nextAccess, nextRefresh, err := database.RotateRefreshToken(ctx, refresh, client.ID)
	if err != nil || rotated.User.ID != admin.ID || nextAccess == "" || nextRefresh == "" {
		t.Fatalf("rotate: %#v %v", rotated, err)
	}
	if rotated.AuthTime.Unix() != 1_700_000_000 {
		t.Errorf("auth_time lost on refresh: %v", rotated.AuthTime)
	}
	if _, _, _, err = database.RotateRefreshToken(ctx, refresh, client.ID); err == nil {
		t.Fatal("refresh token was reusable")
	}
	if err = database.SetClaimMapping(ctx, admin.ID, client.ID, "sub", "username", "", ""); err == nil {
		t.Fatal("reserved claim accepted")
	}
	for _, claim := range []string{"email", "email_verified", "preferred_username", "Name", "groups"} { // AZ-5
		if err = database.SetClaimMapping(ctx, admin.ID, client.ID, claim, "static", "x", ""); err == nil {
			t.Fatalf("static identity claim %q accepted", claim)
		}
	}
	if err = database.SetClaimMapping(ctx, admin.ID, client.ID, "department", "static", "physics", ""); err != nil {
		t.Fatal(err)
	}
	if err = database.SetClaimMapping(ctx, admin.ID, client.ID, "roles", "groups", "", ""); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateGroup(ctx, admin.ID, "staff", "", ""); err != nil {
		t.Fatal(err)
	}
	groupList, err := database.ListGroups(ctx)
	if err != nil || len(groupList) == 0 {
		t.Fatalf("groups: %v", err)
	}
	if err = database.AddGroupMember(ctx, admin.ID, groupList[0].ID, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	extra, err := database.ResolveClaims(ctx, admin, client.ID, "openid groups")
	if err != nil || extra["department"] != "physics" {
		t.Fatalf("claims: %#v %v", extra, err)
	}
	if names, _ := extra["roles"].([]string); len(names) != 1 || names[0] != "staff" {
		t.Fatalf("groups claim: %#v", extra["roles"])
	}
	if names, _ := extra["groups"].([]string); len(names) != 1 {
		t.Fatalf("groups scope claim: %#v", extra["groups"])
	}
	if got, err := database.AccessTokenClient(ctx, nextAccess); err != nil || got != client.ID {
		t.Fatalf("access token client %q %v", got, err)
	}
	if err = database.RevokeOIDCToken(ctx, nextAccess, "other-client", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.UserByAccessToken(ctx, nextAccess); err != nil {
		t.Fatal("another client revoked the token")
	}
	if err = database.RevokeOIDCToken(ctx, nextRefresh, client.ID, "refresh_token"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.UserByAccessToken(ctx, nextAccess); err == nil {
		t.Fatal("access token survived refresh revocation")
	}
	if _, _, _, err = database.RotateRefreshToken(ctx, nextRefresh, client.ID); err == nil {
		t.Fatal("revoked refresh token was usable")
	}
	if err = database.RevokeOIDCToken(ctx, "unknown", client.ID, ""); err != nil {
		t.Fatal("unknown token must not error")
	}
	key, kid, err := database.SigningKey(ctx)
	if err != nil || key == nil || kid == "" {
		t.Fatalf("signing key: %q %v", kid, err)
	}
	key2, kid2, err := database.SigningKey(ctx)
	if err != nil || kid2 != kid || !keys.Matches(key2, key.Public()) {
		t.Fatal("signing key was not stable")
	}
}

func TestSQLiteNestedGroupsRBACAndServiceAccounts(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	admin, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.CreateUser(ctx, admin.ID, "alice", "alice@example.com", "Alice", "another secure password", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	users, err := database.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var alice domain.User
	for _, user := range users {
		if user.Username == "alice" {
			alice = user
		}
	}
	if alice.ID == "" {
		t.Fatal("alice not found")
	}
	if err = database.CreateGroup(ctx, admin.ID, "Engineering", "Parent group", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateGroup(ctx, admin.ID, "Platform", "Child group", "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	groups, err := database.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	groupIDs := map[string]string{}
	for _, group := range groups {
		groupIDs[group.Name] = group.ID
	}
	if err = database.AddGroupMember(ctx, admin.ID, groupIDs["Platform"], alice.ID, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	if err = database.AddGroupChild(ctx, admin.ID, groupIDs["Engineering"], groupIDs["Platform"], "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	if err = database.AddGroupChild(ctx, admin.ID, groupIDs["Platform"], groupIDs["Engineering"], "127.0.0.1:1234"); err == nil {
		t.Fatal("accepted a group cycle")
	}
	if err = database.CreateRole(ctx, admin.ID, "Directory readers", "Read directory", []string{"users.read", "groups.read", "unknown"}, "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	roles, err := database.ListRoles(ctx)
	if err != nil || len(roles) != 1 {
		t.Fatalf("roles: %#v %v", roles, err)
	}
	if err = database.AssignRole(ctx, admin.ID, roles[0].ID, "group", groupIDs["Engineering"], "127.0.0.1:1234"); err != nil {
		t.Fatal(err)
	}
	allowed, err := database.HasPermission(ctx, alice.ID, "users.read")
	if err != nil || !allowed {
		t.Fatalf("inherited permission: %v %v", allowed, err)
	}
	allowed, err = database.HasPermission(ctx, alice.ID, "users.write")
	if err != nil || allowed {
		t.Fatalf("unexpected permission: %v %v", allowed, err)
	}
	account, token, err := database.CreateServiceAccount(ctx, admin.ID, "backup", roles[0].ID, "127.0.0.1:1234")
	if err != nil || token == "" {
		t.Fatalf("service account: %#v %v", account, err)
	}
	principal, permissions, err := database.ServiceAccountByToken(ctx, token)
	if err != nil || principal.ID != account.ID || len(permissions) != 2 {
		t.Fatalf("service authentication: %#v %#v %v", principal, permissions, err)
	}
	events, err := database.ListAuditEvents(ctx, 100)
	if err != nil || len(events) < 6 {
		t.Fatalf("audit events: %d %v", len(events), err)
	}
}

func TestSQLiteScopedPermissions(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	admin, err := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.CreateUser(ctx, admin.ID, "bob", "bob@example.com", "Bob", "another secure password", "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	users, _ := database.ListUsers(ctx)
	var bob domain.User
	for _, u := range users {
		if u.Username == "bob" {
			bob = u
		}
	}
	appA, _, err := database.CreateOIDCClient(ctx, admin.ID, "A", []string{"https://a.example/cb"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	appB, _, err := database.CreateOIDCClient(ctx, admin.ID, "B", []string{"https://b.example/cb"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Parent", "Child", "Other"} {
		if err = database.CreateGroup(ctx, admin.ID, name, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	groups, _ := database.ListGroups(ctx)
	ids := map[string]string{}
	for _, g := range groups {
		ids[g.Name] = g.ID
	}
	if err = database.AddGroupChild(ctx, admin.ID, ids["Parent"], ids["Child"], ""); err != nil {
		t.Fatal(err)
	}

	if err = database.CreateRole(ctx, admin.ID, "bad", "", []string{"applications.read@application:missing"}, ""); err == nil {
		t.Fatal("accepted unknown resource")
	}
	if err = database.CreateRole(ctx, admin.ID, "bad", "", []string{"users.read@group:" + ids["Parent"]}, ""); err == nil {
		t.Fatal("accepted unscopable permission")
	}
	perms := []string{"applications.write@application:" + appA.ID, "groups.write@group:" + ids["Parent"]}
	if err = database.CreateRole(ctx, admin.ID, "Scoped", "", perms, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ := database.ListRoles(ctx)
	if len(roles) != 1 || len(roles[0].Permissions) != 2 {
		t.Fatalf("roles: %#v", roles)
	}
	if err = database.AssignRole(ctx, admin.ID, roles[0].ID, "user", bob.ID, ""); err != nil {
		t.Fatal(err)
	}

	if ok, _ := database.HasPermission(ctx, bob.ID, "applications.write"); ok {
		t.Fatal("scoped grant acted as global")
	}
	if ok, err := database.HasPermissionOn(ctx, bob.ID, "applications.write", "application", appA.ID); err != nil || !ok {
		t.Fatalf("app A denied: %v", err)
	}
	if ok, _ := database.HasPermissionOn(ctx, bob.ID, "applications.write", "application", appB.ID); ok {
		t.Fatal("app B allowed")
	}
	if ok, _ := database.HasPermissionOn(ctx, bob.ID, "applications.read", "application", appA.ID); ok {
		t.Fatal("write grant implied read")
	}
	for _, name := range []string{"Parent", "Child"} {
		if ok, _ := database.HasPermissionOn(ctx, bob.ID, "groups.write", "group", ids[name]); !ok {
			t.Fatalf("%s denied", name)
		}
	}
	if ok, _ := database.HasPermissionOn(ctx, bob.ID, "groups.write", "group", ids["Other"]); ok {
		t.Fatal("unrelated group allowed")
	}
	scope, err := database.ScopeFor(ctx, bob.ID, "groups.write", "group")
	if err != nil || scope.All || len(scope.IDs) != 2 {
		t.Fatalf("scope: %#v %v", scope, err)
	}
	if ok, _ := database.HasPermissionOn(ctx, admin.ID, "applications.write", "application", appB.ID); !ok {
		t.Fatal("administrator lost global access")
	}
}

func TestSQLiteUserDisableAndPasswordReset(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "a@example.com", "Admin", "correct horse battery staple", "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	admin, _ := database.Authenticate(ctx, "admin", "correct horse battery staple")
	if err = database.CreateUser(ctx, admin.ID, "carol", "c@example.com", "Carol", "carol original password", ""); err != nil {
		t.Fatal(err)
	}
	carol, err := database.UserByUsername(ctx, "CAROL")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := database.CreateSession(ctx, carol.ID, time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.Session(ctx, token); err != nil {
		t.Fatal(err)
	}

	if err = database.SetUserPassword(ctx, admin.ID, carol.ID, "short", ""); err == nil {
		t.Fatal("accepted a weak password")
	}
	if err = database.SetUserPassword(ctx, admin.ID, carol.ID, "a brand new password", ""); err != nil {
		t.Fatal(err)
	}
	if _, err = database.Session(ctx, token); err == nil {
		t.Fatal("session survived password reset")
	}
	if _, err = database.Authenticate(ctx, "carol", "carol original password"); err == nil {
		t.Fatal("old password still works")
	}
	if _, err = database.Authenticate(ctx, "carol", "a brand new password"); err != nil {
		t.Fatal(err)
	}

	if err = database.SetUserActive(ctx, admin.ID, carol.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if u, err := database.Authenticate(ctx, "carol", "a brand new password"); err == nil && u.Active {
		t.Fatal("disabled user authenticated")
	}
	if err = database.SetUserActive(ctx, admin.ID, carol.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.SetUserActive(ctx, admin.ID, admin.ID, false, ""); err == nil {
		t.Fatal("administrator disabled themselves")
	}
	if err = database.CreateAdminUser(ctx, "second", "", "", "second admin password"); err != nil {
		t.Fatal(err)
	}
	second, _ := database.UserByUsername(ctx, "second")
	if err = database.SetUserActive(ctx, second.ID, admin.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.SetUserActive(ctx, admin.ID, second.ID, false, ""); err == nil {
		t.Fatal("last active administrator was disabled")
	}
}

func TestSQLiteManageOIDCClients(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "a@example.com", "Admin", "correct horse battery staple", ""); err != nil {
		t.Fatal(err)
	}
	admin, _ := database.Authenticate(ctx, "admin", "correct horse battery staple")
	client, secret, err := database.CreateOIDCClient(ctx, admin.ID, "App", []string{"https://app.example/cb"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := database.CreateOIDCClient(ctx, admin.ID, "Native", []string{"https://native.example/cb"}, false, "")
	if err != nil {
		t.Fatal(err)
	}

	if err = database.UpdateOIDCClient(ctx, admin.ID, client.ID, "Renamed", []string{"https://app.example/new", "javascript:alert(1)"}, ""); err == nil {
		t.Fatal("accepted an invalid redirect URI")
	}
	if err = database.UpdateOIDCClient(ctx, admin.ID, client.ID, "Renamed", []string{"https://app.example/new"}, ""); err != nil {
		t.Fatal(err)
	}
	got, _ := database.OIDCClient(ctx, client.ID)
	if got.Name != "Renamed" || len(got.RedirectURIs) != 1 || got.RedirectURIs[0] != "https://app.example/new" {
		t.Fatalf("update: %#v", got)
	}
	if err = database.UpdateOIDCClient(ctx, admin.ID, "missing", "X", []string{"https://x.example/cb"}, ""); err == nil {
		t.Fatal("updated a missing client")
	}

	next, err := database.RotateOIDCClientSecret(ctx, admin.ID, client.ID, "")
	if err != nil || next == "" || next == secret {
		t.Fatalf("rotate: %q %v", next, err)
	}
	if _, err = database.AuthenticateOIDCClient(ctx, client.ID, secret); err == nil {
		t.Fatal("old secret still works")
	}
	if _, err = database.AuthenticateOIDCClient(ctx, client.ID, next); err != nil {
		t.Fatal(err)
	}
	if _, err = database.RotateOIDCClientSecret(ctx, admin.ID, public.ID, ""); err == nil {
		t.Fatal("rotated a public client")
	}

	if err = database.CreateRole(ctx, admin.ID, "scoped", "", []string{"applications.read@application:" + client.ID}, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.DeleteOIDCClient(ctx, admin.ID, client.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = database.OIDCClient(ctx, client.ID); err == nil {
		t.Fatal("client survived deletion")
	}
	roles, _ := database.ListRoles(ctx)
	for _, r := range roles {
		for _, p := range r.Permissions {
			if strings.Contains(p, client.ID) {
				t.Fatalf("dangling scoped grant %q", p)
			}
		}
	}
	if err = database.DeleteOIDCClient(ctx, admin.ID, client.ID, ""); err == nil {
		t.Fatal("deleted twice")
	}
}

func TestSQLiteRemovalsAndServiceAccountControls(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "a@example.com", "Admin", "correct horse battery staple", ""); err != nil {
		t.Fatal(err)
	}
	admin, _ := database.Authenticate(ctx, "admin", "correct horse battery staple")
	for _, name := range []string{"Parent", "Child"} {
		if err = database.CreateGroup(ctx, admin.ID, name, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	groups, _ := database.ListGroups(ctx)
	ids := map[string]string{}
	for _, g := range groups {
		ids[g.Name] = g.ID
	}
	if err = database.AddGroupMember(ctx, admin.ID, ids["Parent"], admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.AddGroupChild(ctx, admin.ID, ids["Parent"], ids["Child"], ""); err != nil {
		t.Fatal(err)
	}
	groups, _ = database.ListGroups(ctx)
	for _, g := range groups {
		if g.Name == "Parent" && (len(g.Members) != 1 || len(g.Children) != 1 || g.Children[0].Name != "Child") {
			t.Fatalf("group refs: %#v", g)
		}
	}
	if err = database.RemoveGroupMember(ctx, admin.ID, ids["Parent"], admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.RemoveGroupMember(ctx, admin.ID, ids["Parent"], admin.ID, ""); err == nil {
		t.Fatal("removed a missing membership")
	}
	if err = database.RemoveGroupChild(ctx, admin.ID, ids["Parent"], ids["Child"], ""); err != nil {
		t.Fatal(err)
	}
	if err = database.AddGroupChild(ctx, admin.ID, ids["Child"], ids["Parent"], ""); err != nil {
		t.Fatal("link reversal should be allowed once the old link is gone: ", err)
	}

	if err = database.CreateRole(ctx, admin.ID, "Reader", "", []string{"groups.read"}, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ := database.ListRoles(ctx)
	account, token, err := database.CreateServiceAccount(ctx, admin.ID, "ci", roles[0].ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.AssignRole(ctx, admin.ID, roles[0].ID, "group", ids["Parent"], ""); err != nil {
		t.Fatal(err)
	}
	roles, _ = database.ListRoles(ctx)
	if len(roles[0].Assignments) != 2 {
		t.Fatalf("assignments: %#v", roles[0].Assignments)
	}
	if err = database.UnassignRole(ctx, admin.ID, roles[0].ID, "group", ids["Parent"], ""); err != nil {
		t.Fatal(err)
	}
	if err = database.UnassignRole(ctx, admin.ID, roles[0].ID, "group", ids["Parent"], ""); err == nil {
		t.Fatal("unassigned twice")
	}
	if err = database.UnassignRole(ctx, admin.ID, roles[0].ID, "bogus", ids["Parent"], ""); err == nil {
		t.Fatal("accepted bogus subject")
	}

	if _, _, err = database.ServiceAccountByToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	if err = database.SetServiceAccountActive(ctx, admin.ID, account.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.ServiceAccountByToken(ctx, token); err == nil {
		t.Fatal("disabled account token worked")
	}
	if err = database.SetServiceAccountActive(ctx, admin.ID, account.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	next, err := database.RotateServiceAccountToken(ctx, admin.ID, account.ID, "")
	if err != nil || next == token {
		t.Fatalf("rotate: %v", err)
	}
	if _, _, err = database.ServiceAccountByToken(ctx, token); err == nil {
		t.Fatal("old token survived rotation")
	}
	if _, _, err = database.ServiceAccountByToken(ctx, next); err != nil {
		t.Fatal(err)
	}

	if err = database.DeleteRole(ctx, admin.ID, roles[0].ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, perms, _ := database.ServiceAccountByToken(ctx, next); len(perms) != 0 {
		t.Fatalf("deleted role still grants %v", perms)
	}
	if err = database.DeleteRole(ctx, admin.ID, roles[0].ID, ""); err == nil {
		t.Fatal("deleted a role twice")
	}
}

func TestSQLiteEmailOutboxRetriesAndLeases(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = database.EnqueueEmail(ctx, "not an address", "s", "b"); err == nil {
		t.Fatal("queued an invalid recipient")
	}
	if _, err = database.EnqueueEmail(ctx, "a@example.com", "bad\r\nsubject", "b"); err == nil {
		t.Fatal("queued a multi-line subject")
	}
	id, err := database.EnqueueEmail(ctx, "a@example.com", "Hello", "Body")
	if err != nil {
		t.Fatal(err)
	}
	first, err := database.ClaimDueEmail(ctx, "w1", time.Minute)
	if err != nil || first.ID != id {
		t.Fatalf("claim: %#v %v", first, err)
	}
	if _, err = database.ClaimDueEmail(ctx, "w2", time.Minute); err == nil {
		t.Fatal("a leased message was claimed twice")
	}
	if err = database.FinishEmail(ctx, "w2", id, nil); err == nil {
		t.Fatal("a non-owner finished the message")
	}
	if err = database.FinishEmail(ctx, "w1", id, context.DeadlineExceeded); err != nil {
		t.Fatal(err)
	}
	if _, err = database.ClaimDueEmail(ctx, "w1", time.Minute); err == nil {
		t.Fatal("failed message retried without backoff")
	}
	pending, failed, _ := database.EmailQueueStats(ctx)
	if pending != 1 || failed != 0 {
		t.Fatalf("stats pending=%d failed=%d", pending, failed)
	}
	// make it due again and let it succeed
	if _, err = database.db.ExecContext(ctx, database.tq(`UPDATE email_outbox SET next_attempt_at=?`), time.Now().Add(-time.Second).UTC()); err != nil {
		t.Fatal(err)
	}
	again, err := database.ClaimDueEmail(ctx, "w1", time.Minute)
	if err != nil || again.Attempts != 1 {
		t.Fatalf("reclaim: %#v %v", again, err)
	}
	if err = database.FinishEmail(ctx, "w1", id, nil); err != nil {
		t.Fatal(err)
	}
	if _, err = database.ClaimDueEmail(ctx, "w1", time.Minute); err == nil {
		t.Fatal("sent message was claimed")
	}
	// permanent failure after the attempt limit
	id2, _ := database.EnqueueEmail(ctx, "b@example.com", "Again", "Body")
	for i := 0; i < maxEmailAttempts; i++ {
		if _, err = database.db.ExecContext(ctx, database.tq(`UPDATE email_outbox SET next_attempt_at=? WHERE id=?`), time.Now().Add(-time.Second).UTC(), id2); err != nil {
			t.Fatal(err)
		}
		m, err := database.ClaimDueEmail(ctx, "w1", time.Minute)
		if err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if err = database.FinishEmail(ctx, "w1", m.ID, context.Canceled); err != nil {
			t.Fatal(err)
		}
	}
	if _, failed, _ = database.EmailQueueStats(ctx); failed != 1 {
		t.Fatalf("failed count %d", failed)
	}
}

func TestSQLitePasswordRecoveryRules(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "a@example.com", "Admin", "correct horse battery staple", ""); err != nil {
		t.Fatal(err)
	}
	admin, _ := database.Authenticate(ctx, "admin", "correct horse battery staple")
	mk := func(name, email string) domain.User {
		if err := database.CreateUser(ctx, admin.ID, name, email, name, name+" original password", ""); err != nil {
			t.Fatal(err)
		}
		u, _ := database.UserByUsername(ctx, name)
		return u
	}
	mk("noemail", "")
	mk("shared1", "shared@example.com")
	mk("shared2", "other@example.com")
	// directory synchronization can still leave two accounts with one address, which recovery must treat as ambiguous
	if _, err = database.db.ExecContext(ctx, database.tq(`UPDATE users SET email='shared@example.com' WHERE username='shared2'`)); err != nil {
		t.Fatal(err)
	}
	disabled := mk("gone", "gone@example.com")
	if err = database.SetUserActive(ctx, admin.ID, disabled.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	ldapUser := mk("ldapuser", "ldap@example.com")
	if _, err = database.db.ExecContext(ctx, database.tq(`INSERT INTO ldap_sources(id,name,url,base_dn,user_base_dn,group_base_dn,user_filter,group_filter,username_attr,email_attr,display_name_attr,group_name_attr,group_member_attr) VALUES('s1','dir','ldap://x','dc=x','dc=x','dc=x','(a=b)','(a=b)','uid','mail','cn','cn','member')`)); err != nil {
		t.Fatal(err)
	}
	if _, err = database.db.ExecContext(ctx, database.tq(`INSERT INTO external_ldap_users(source_id,external_dn,user_id) VALUES('s1','cn=ldapuser',?)`), ldapUser.ID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"noemail", "NOBODY", "shared@example.com", "gone", "ldapuser", "ldap@example.com", ""} {
		if err = database.RequestPasswordReset(ctx, id, "https://sso.example.com", ""); err != nil {
			t.Fatalf("%q: %v", id, err)
		}
	}
	if pending, _, _ := database.EmailQueueStats(ctx); pending != 0 {
		t.Fatalf("%d emails queued for ineligible accounts", pending)
	}

	local := mk("erin", "erin@example.com")
	if err = database.RequestPasswordReset(ctx, "ERIN@example.com", "https://sso.example.com/", ""); err != nil {
		t.Fatal(err)
	}
	msg, err := database.ClaimDueEmail(ctx, "w", time.Minute)
	if err != nil || msg.To != "erin@example.com" || !strings.Contains(msg.Body, "https://sso.example.com/login/reset?token=") {
		t.Fatalf("email: %#v %v", msg, err)
	}
	token := strings.Fields(msg.Body[strings.Index(msg.Body, "token=")+6:])[0]
	if !database.PasswordResetTokenValid(ctx, token) {
		t.Fatal("fresh token invalid")
	}
	session, _, _ := database.CreateSession(ctx, local.ID, time.Hour, "")

	// expiry
	if _, err = database.db.ExecContext(ctx, database.tq(`UPDATE password_reset_tokens SET expires_at=?`), time.Now().Add(-time.Minute).UTC()); err != nil {
		t.Fatal(err)
	}
	if err = database.ResetPasswordWithToken(ctx, token, "a brand new password", ""); err == nil {
		t.Fatal("expired token accepted")
	}
	if _, err = database.db.ExecContext(ctx, database.tq(`UPDATE password_reset_tokens SET expires_at=?`), time.Now().Add(time.Hour).UTC()); err != nil {
		t.Fatal(err)
	}

	if err = database.ResetPasswordWithToken(ctx, token, "short", ""); err == nil {
		t.Fatal("weak password accepted")
	}
	if !database.PasswordResetTokenValid(ctx, token) {
		t.Fatal("a rejected weak password burned the token")
	}
	if err = database.ResetPasswordWithToken(ctx, token, "a brand new password", ""); err != nil {
		t.Fatal(err)
	}
	if _, err = database.Session(ctx, session); err == nil {
		t.Fatal("session survived recovery")
	}
	if err = database.ResetPasswordWithToken(ctx, token, "yet another password", ""); err == nil {
		t.Fatal("token reused")
	}
	if _, err = database.Authenticate(ctx, "erin", "a brand new password"); err != nil {
		t.Fatal(err)
	}

	// a newer request replaces older links
	if _, err = database.db.ExecContext(ctx, database.tq(`UPDATE password_reset_tokens SET created_at=?`), time.Now().Add(-time.Hour).UTC()); err != nil {
		t.Fatal(err)
	}
	_ = database.RequestPasswordReset(ctx, "erin", "https://sso.example.com", "")
	first, _ := database.ClaimDueEmail(ctx, "w", time.Minute)
	t1 := strings.Fields(first.Body[strings.Index(first.Body, "token=")+6:])[0]
	if _, err = database.db.ExecContext(ctx, database.tq(`UPDATE password_reset_tokens SET created_at=?`), time.Now().Add(-time.Hour).UTC()); err != nil {
		t.Fatal(err)
	}
	_ = database.RequestPasswordReset(ctx, "erin", "https://sso.example.com", "")
	if database.PasswordResetTokenValid(ctx, t1) {
		t.Fatal("older link still valid after a newer request")
	}
}
