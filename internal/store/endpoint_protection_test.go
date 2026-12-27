package store

import (
	"context"
	"errors"
	"testing"

	"nativesso/internal/domain"
)

type protectionFixture struct {
	db       *Store
	admin    domain.User
	delegate domain.User
	clientID string
	spID     string
}

func newProtectionFixture(t *testing.T) protectionFixture {
	t.Helper()
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateInitialAdmin(ctx, "admin", "admin@example.com", "Administrator", "correct horse battery staple", "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	admin, _ := database.UserByUsername(ctx, "admin")
	if err = database.CreateUser(ctx, admin.ID, "dee", "dee@example.com", "Dee", "dee long password", ""); err != nil {
		t.Fatal(err)
	}
	dee, _ := database.UserByUsername(ctx, "dee")
	if err = database.CreateRole(ctx, admin.ID, "app-admin", "", []string{"applications.write", "applications.read"}, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ := database.ListRoles(ctx)
	for _, r := range roles {
		if r.Name == "app-admin" {
			if err = database.AssignRole(ctx, admin.ID, r.ID, "user", dee.ID, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	client, _, err := database.CreateOIDCClient(ctx, admin.ID, "App", []string{"https://app.example/cb"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.CreateSAMLServiceProvider(ctx, admin.ID, "https://sp.example/meta", "SP", "https://sp.example/acs", "persistent", ""); err != nil {
		t.Fatal(err)
	}
	sps, _ := database.ListSAMLServiceProviders(ctx)
	return protectionFixture{db: database, admin: admin, delegate: dee, clientID: client.ID, spID: sps[0].ID}
}

func as(user domain.User, fresh bool) context.Context {
	return WithFreshAuth(WithActor(context.Background(), Actor{UserID: user.ID}), fresh)
}

// FE-13: by default, changing where an application sends tokens needs a fresh sign-in; other edits do not.
func TestEndpointChangesNeedAFreshSignInByDefault(t *testing.T) {
	f := newProtectionFixture(t)
	stale, fresh := as(f.delegate, false), as(f.delegate, true)
	if err := f.db.UpdateOIDCClient(stale, f.delegate.ID, f.clientID, "Renamed", []string{"https://app.example/cb"}, ""); err != nil {
		t.Errorf("a rename was refused: %v", err)
	}
	if err := f.db.UpdateOIDCClient(stale, f.delegate.ID, f.clientID, "Renamed", []string{"https://evil.example/cb"}, ""); !errors.Is(err, ErrFreshAuthRequired) {
		t.Errorf("a redirect URI change without a fresh sign-in: %v", err)
	}
	if err := f.db.UpdateOIDCClient(fresh, f.delegate.ID, f.clientID, "Renamed", []string{"https://app.example/cb", "https://app.example/cb2"}, ""); err != nil {
		t.Errorf("a redirect URI change with a fresh sign-in: %v", err)
	}
	// SAML: ACS URLs, entity ID, certificate and logout URL
	if err := f.db.UpdateSAMLServiceProvider(stale, f.delegate.ID, f.spID, "https://sp.example/meta", "SP", []string{"https://evil.example/acs"}, "persistent", ""); !errors.Is(err, ErrFreshAuthRequired) {
		t.Errorf("an ACS change without a fresh sign-in: %v", err)
	}
	if err := f.db.UpdateSAMLServiceProvider(stale, f.delegate.ID, f.spID, "https://sp.example/meta", "SP renamed", []string{"https://sp.example/acs"}, "persistent", ""); err != nil {
		t.Errorf("a SAML rename was refused: %v", err)
	}
	if err := f.db.SetSAMLServiceProviderSecurity(stale, f.delegate.ID, f.spID, "https://sp.example/slo", "", ""); !errors.Is(err, ErrFreshAuthRequired) {
		t.Errorf("a logout URL change without a fresh sign-in: %v", err)
	}
	if err := f.db.UpdateSAMLServiceProvider(fresh, f.delegate.ID, f.spID, "https://sp.example/meta", "SP", []string{"https://sp.example/acs2"}, "persistent", ""); err != nil {
		t.Errorf("an ACS change with a fresh sign-in: %v", err)
	}
	// the command line has no actor and is trusted
	if err := f.db.UpdateSAMLServiceProvider(context.Background(), "", f.spID, "https://sp.example/meta", "SP", []string{"https://sp.example/acs3"}, "persistent", ""); err != nil {
		t.Errorf("a change with no actor: %v", err)
	}
}

// The level is per application, and changing it is itself held to the level the application has now.
func TestEndpointProtectionLevelsArePerApplication(t *testing.T) {
	f := newProtectionFixture(t)
	stale, fresh := as(f.delegate, false), as(f.delegate, true)
	if err := f.db.SetEndpointProtection(stale, f.delegate.ID, domain.AppOIDC, f.clientID, ProtectionAudit, ""); !errors.Is(err, ErrFreshAuthRequired) {
		t.Fatalf("the level was lowered without a fresh sign-in: %v", err)
	}
	if err := f.db.SetEndpointProtection(fresh, f.delegate.ID, domain.AppOIDC, f.clientID, ProtectionAudit, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.UpdateOIDCClient(stale, f.delegate.ID, f.clientID, "App", []string{"https://other.example/cb"}, ""); err != nil {
		t.Errorf("an audit-only application refused a change: %v", err)
	}
	// the other application keeps the default
	if err := f.db.UpdateSAMLServiceProvider(stale, f.delegate.ID, f.spID, "https://sp.example/meta", "SP", []string{"https://evil.example/acs"}, "persistent", ""); !errors.Is(err, ErrFreshAuthRequired) {
		t.Errorf("the level of one application leaked to another: %v", err)
	}
	levels, _ := f.db.EndpointProtections(context.Background())
	if levels["oidc:"+f.clientID] != ProtectionAudit {
		t.Errorf("levels: %v", levels)
	}
	if err := f.db.SetEndpointProtection(fresh, f.delegate.ID, domain.AppOIDC, f.clientID, "nonsense", ""); err == nil {
		t.Error("an unknown level was accepted")
	}
}

// "rights": while an administrator can use the application, only an administrator may change where it sends tokens.
// New applications are restricted to assigned users, so an administrator can use one only once assigned.
func TestEndpointProtectionRightsLevelNeedsAnAdministrator(t *testing.T) {
	f := newProtectionFixture(t)
	if err := f.db.SetEndpointProtection(as(f.admin, true), f.admin.ID, domain.AppOIDC, f.clientID, ProtectionRights, ""); err != nil {
		t.Fatal(err)
	}
	// no administrator can use the application yet: it is the delegate's to manage
	if err := f.db.UpdateOIDCClient(as(f.delegate, true), f.delegate.ID, f.clientID, "App", []string{"https://app.example/cb1"}, ""); err != nil {
		t.Errorf("a delegate was refused for an application no administrator can use: %v", err)
	}
	// an administrator is assigned: now only an administrator may redirect it
	if err := f.db.AddAppAssignment(as(f.admin, true), f.admin.ID, domain.AppOIDC, f.clientID, "user", f.admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.UpdateOIDCClient(as(f.delegate, true), f.delegate.ID, f.clientID, "App", []string{"https://evil.example/cb"}, ""); err == nil {
		t.Error("a delegate changed the redirect of an application an administrator can use")
	}
	if err := f.db.UpdateOIDCClient(as(f.admin, true), f.admin.ID, f.clientID, "App", []string{"https://app.example/cb2"}, ""); err != nil {
		t.Errorf("an administrator was refused: %v", err)
	}
	// opening the application to everyone reaches the administrator too
	if err := f.db.RemoveAppAssignment(as(f.admin, true), f.admin.ID, domain.AppOIDC, f.clientID, "user", f.admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetAppAccessSettings(as(f.admin, true), f.admin.ID, domain.AppOIDC, f.clientID, false, domain.AuthAny, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.UpdateOIDCClient(as(f.delegate, true), f.delegate.ID, f.clientID, "App", []string{"https://evil.example/cb"}, ""); err == nil {
		t.Error("a delegate changed the redirect of an application open to everyone")
	}
}

func countAudit(t *testing.T, d *Store, action string) int {
	t.Helper()
	var n int
	if err := d.db.QueryRow(d.query(`SELECT COUNT(*) FROM audit_events WHERE event_type=$1`), action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The level can be set only for an application that exists, is removed with it, and a change that is refused later
// leaves no audit record of an endpoint change.
func TestEndpointProtectionHousekeepingAndAudit(t *testing.T) {
	f := newProtectionFixture(t)
	fresh := as(f.delegate, true)
	if err := f.db.SetEndpointProtection(fresh, f.delegate.ID, domain.AppOIDC, "no-such-app", ProtectionAudit, ""); err == nil {
		t.Error("a level was stored for an application that does not exist")
	}
	if err := f.db.SetEndpointProtection(fresh, f.delegate.ID, domain.AppOIDC, f.clientID, ProtectionRights, ""); err != nil {
		t.Fatal(err)
	}
	before := countAudit(t, f.db, "app.endpoint_changed")
	// a second provider takes the entity ID the first one is changed to: the update is refused after the protection check
	if err := f.db.CreateSAMLServiceProvider(context.Background(), f.admin.ID, "https://other.example/meta", "Other", "https://other.example/acs", "persistent", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.db.UpdateSAMLServiceProvider(fresh, f.delegate.ID, f.spID, "https://other.example/meta", "SP", []string{"https://sp.example/acs2"}, "persistent", ""); err == nil {
		t.Fatal("a duplicate entity ID was accepted")
	}
	if after := countAudit(t, f.db, "app.endpoint_changed"); after != before {
		t.Errorf("a refused change was audited as made (%d -> %d)", before, after)
	}
	if err := f.db.UpdateSAMLServiceProvider(fresh, f.delegate.ID, f.spID, "https://sp.example/meta", "SP", []string{"https://sp.example/acs2"}, "persistent", ""); err != nil {
		t.Fatal(err)
	}
	if after := countAudit(t, f.db, "app.endpoint_changed"); after != before+1 {
		t.Errorf("a change that was made was not audited (%d -> %d)", before, after)
	}
	if err := f.db.DeleteOIDCClient(context.Background(), f.admin.ID, f.clientID, ""); err != nil {
		t.Fatal(err)
	}
	if levels, _ := f.db.EndpointProtections(context.Background()); len(levels) != 0 {
		t.Errorf("the level of a deleted application stayed behind: %v", levels)
	}
}
