package store

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

func TestApplicationAccessDecisions(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "access.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	for _, n := range []string{"ann", "ben", "cat"} {
		if err := database.CreateUser(ctx, admin.ID, n, "", n, n+" long password", ""); err != nil {
			t.Fatal(err)
		}
	}
	ann, _ := database.UserByUsername(ctx, "ann")
	ben, _ := database.UserByUsername(ctx, "ben")
	cat, _ := database.UserByUsername(ctx, "cat")
	client, _, err := database.CreateOIDCClient(ctx, admin.ID, "Wiki", []string{"https://wiki.example/cb"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.CreateSAMLServiceProvider(ctx, admin.ID, "https://crm.example/sp", "CRM", "https://crm.example/acs", "persistent", ""); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateProxyApp(ctx, admin.ID, domain.ProxyApp{Name: "Grafana", ExternalURL: "https://grafana.example", Mode: "forward"}, "https://sso.example", ""); err != nil {
		t.Fatal(err)
	}
	apps, err := database.ListApps(ctx)
	if err != nil || len(apps) != 3 {
		t.Fatalf("apps %v %v", apps, err)
	}
	ids := map[string]domain.AppRef{}
	for _, app := range apps {
		ids[app.Kind] = app
	}

	// All kinds deny by default. Explicitly publish each for the open-app checks.
	for _, app := range apps {
		d, e := database.CheckAppAccess(ctx, ann.ID, app.Kind, app.ID)
		if e != nil || d.Allowed || !d.Restricted {
			t.Fatalf("new app %+v %v", d, e)
		}
		if e = database.SetAppAccessSettings(ctx, admin.ID, app.Kind, app.ID, false, domain.AuthAny, ""); e != nil {
			t.Fatal(e)
		}
	}
	decision, err := database.CheckAppAccess(ctx, ann.ID, domain.AppOIDC, client.ID)
	if err != nil || !decision.Allowed || !strings.Contains(decision.Reasons[0], "open to all users") {
		t.Fatalf("open app: %+v %v", decision, err)
	}

	// Restricted with nobody assigned denies everyone.
	if err = database.SetAppAccessSettings(ctx, admin.ID, domain.AppOIDC, client.ID, true, domain.AuthMFA, ""); err != nil {
		t.Fatal(err)
	}
	if decision, _ = database.CheckAppAccess(ctx, ann.ID, domain.AppOIDC, client.ID); decision.Allowed || decision.Requirement != domain.AuthMFA {
		t.Fatalf("restricted, unassigned: %+v", decision)
	}

	// Engineering contains Platform; ann is in Platform (nested), ben in Engineering (direct), cat directly assigned.
	database.CreateGroup(ctx, admin.ID, "Engineering", "", "")
	database.CreateGroup(ctx, admin.ID, "Platform", "", "")
	groups, _ := database.ListGroups(ctx)
	gid := map[string]string{}
	for _, g := range groups {
		gid[g.Name] = g.ID
	}
	if err = database.AddGroupChild(ctx, admin.ID, gid["Engineering"], gid["Platform"], ""); err != nil {
		t.Fatal(err)
	}
	database.AddGroupMember(ctx, admin.ID, gid["Platform"], ann.ID, "")
	database.AddGroupMember(ctx, admin.ID, gid["Engineering"], ben.ID, "")
	if err = database.AddAppAssignment(ctx, admin.ID, domain.AppOIDC, client.ID, "group", gid["Engineering"], ""); err != nil {
		t.Fatal(err)
	}
	if err = database.AddAppAssignment(ctx, admin.ID, domain.AppOIDC, client.ID, "group", gid["Engineering"], ""); err != nil {
		t.Fatalf("a repeated assignment must be harmless: %v", err)
	}
	if err = database.AddAppAssignment(ctx, admin.ID, domain.AppOIDC, client.ID, "user", cat.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.AddAppAssignment(ctx, admin.ID, domain.AppOIDC, client.ID, "user", "missing", ""); err == nil {
		t.Fatal("assigned a user that does not exist")
	}
	if err = database.AddAppAssignment(ctx, admin.ID, domain.AppOIDC, client.ID, "role", cat.ID, ""); err == nil {
		t.Fatal("accepted an unknown subject kind")
	}
	for _, tc := range []struct{ user, reason string }{{ann.ID, "Member of group Engineering through a nested group."}, {ben.ID, "Member of group Engineering."}, {cat.ID, "Assigned directly."}} {
		decision, err = database.CheckAppAccess(ctx, tc.user, domain.AppOIDC, client.ID)
		if err != nil || !decision.Allowed || len(decision.Reasons) != 1 || decision.Reasons[0] != tc.reason {
			t.Errorf("%s: %+v %v", tc.reason, decision, err)
		}
	}
	if decision, _ = database.CheckAppAccess(ctx, admin.ID, domain.AppOIDC, client.ID); decision.Allowed {
		t.Error("an administrator is not exempt from application assignments")
	}

	// The user page lists every application with its reason.
	all, err := database.UserAppAccess(ctx, ann.ID)
	if err != nil || len(all) != 3 {
		t.Fatalf("user access %v %v", all, err)
	}
	for _, d := range all {
		if d.App.Kind == domain.AppSAML && (!d.Allowed || d.Restricted) {
			t.Errorf("open SAML app: %+v", d)
		}
	}

	// Disabled users and applications are denied whatever the assignments.
	if err = database.SetUserActive(ctx, admin.ID, cat.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if decision, _ = database.CheckAppAccess(ctx, cat.ID, domain.AppOIDC, client.ID); decision.Allowed || !strings.Contains(decision.Reasons[0], "disabled") {
		t.Errorf("disabled user: %+v", decision)
	}
	if err = database.SetSAMLServiceProviderActive(ctx, admin.ID, ids[domain.AppSAML].ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if decision, _ = database.CheckAppAccess(ctx, ann.ID, domain.AppSAML, ids[domain.AppSAML].ID); decision.Allowed {
		t.Error("disabled SAML provider allowed")
	}

	// Removing an assignment takes effect at once.
	if err = database.RemoveAppAssignment(ctx, admin.ID, domain.AppOIDC, client.ID, "group", gid["Engineering"], ""); err != nil {
		t.Fatal(err)
	}
	if decision, _ = database.CheckAppAccess(ctx, ben.ID, domain.AppOIDC, client.ID); decision.Allowed {
		t.Error("access survived removing the group assignment")
	}
	if err = database.SetAppAccessSettings(ctx, admin.ID, domain.AppOIDC, client.ID, false, "phone", ""); err == nil {
		t.Error("accepted an unknown requirement")
	}

	// Deleting an application removes its access configuration.
	if err = database.DeleteOIDCClient(ctx, admin.ID, client.ID, ""); err != nil {
		t.Fatal(err)
	}
	var left int
	database.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM app_access_assignments WHERE app_id='`+client.ID+`')+(SELECT COUNT(*) FROM app_access_settings WHERE app_id='`+client.ID+`')`).Scan(&left)
	if left != 0 {
		t.Errorf("%d access rows left after deleting the application", left)
	}
	if _, err = database.CheckAppAccess(ctx, ann.ID, domain.AppOIDC, client.ID); err == nil {
		t.Error("deleted application still checked")
	}
}

// A proxy application's required group from before version 40 becomes a
// group assignment once, and is not re-created after an administrator removes it.
func TestProxyRequiredGroupMigratesOnce(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "proxy-migrate.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	database.CreateGroup(ctx, admin.ID, "Ops", "", "")
	groups, _ := database.ListGroups(ctx)
	if _, err := database.db.ExecContext(ctx, database.tq(`INSERT INTO proxy_apps(id,name,external_url,host,mode,upstream_url,required_group_id,session_hours) VALUES('p1','Old','https://old.example','old.example','forward','',?,8)`), groups[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `DELETE FROM nativesso_schema WHERE version>=40`); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	access, err := database.AppAccess(ctx, domain.AppProxy, "p1")
	if err != nil || !access.Restricted || len(access.Assignments) != 1 || access.Assignments[0].SubjectID != groups[0].ID {
		t.Fatalf("migrated access %+v %v", access, err)
	}
	app, _ := database.ProxyAppByID(ctx, "p1")
	if app.RequiredGroupID != "" {
		t.Error("legacy required group column not cleared")
	}
	if err = database.RemoveAppAssignment(ctx, admin.ID, domain.AppProxy, "p1", "group", groups[0].ID, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if access, _ = database.AppAccess(ctx, domain.AppProxy, "p1"); len(access.Assignments) != 0 || !access.Restricted {
		t.Fatalf("migration re-ran: %+v", access)
	}

	// New proxy applications with a required group get the same assignment.
	if err = database.CreateProxyApp(ctx, admin.ID, domain.ProxyApp{Name: "New", ExternalURL: "https://new.example", Mode: "forward", RequiredGroupID: groups[0].ID}, "https://sso.example", ""); err != nil {
		t.Fatal(err)
	}
	for _, a := range func() []domain.ProxyApp { l, _ := database.ListProxyApps(ctx); return l }() {
		if a.Name != "New" {
			continue
		}
		if access, _ = database.AppAccess(ctx, domain.AppProxy, a.ID); !access.Restricted || len(access.Assignments) != 1 {
			t.Fatalf("new proxy app access %+v", access)
		}
	}
}

func TestSMTPSettingsAreSealed(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "smtp.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	key := bytes.Repeat([]byte{7}, 32)
	database.SetEncryptionKey(key)
	settings := domain.SMTPSettings{Host: "smtp.example.com", Port: "587", Username: "relay", Password: "relay secret", From: "sso@example.com", TLSMode: "starttls"}
	if err := database.SaveSMTPSettings(ctx, admin.ID, settings, ""); err != nil {
		t.Fatal(err)
	}
	var raw string
	database.db.QueryRowContext(ctx, `SELECT password FROM smtp_settings WHERE id=1`).Scan(&raw)
	if !strings.HasPrefix(raw, sealedPrefix) || strings.Contains(raw, "relay secret") {
		t.Fatalf("password stored as %q", raw)
	}
	loaded, err := database.SMTPSettings(ctx)
	if err != nil || loaded.Password != "relay secret" || loaded.Host != "smtp.example.com" || loaded.UpdatedAt == nil {
		t.Fatalf("loaded %+v %v", loaded, err)
	}
	newKey := bytes.Repeat([]byte{9}, 32)
	if _, err = database.RotateEncryptionKey(ctx, newKey); err != nil {
		t.Fatal(err)
	}
	database.SetEncryptionKey(newKey)
	if loaded, err = database.SMTPSettings(ctx); err != nil || loaded.Password != "relay secret" {
		t.Fatalf("after key rotation %+v %v", loaded, err)
	}
	database.SetEncryptionKey(key)
	if _, err = database.SMTPSettings(ctx); err == nil {
		t.Fatal("the old key still decrypts the password")
	}
	database.SetEncryptionKey(newKey)
	if err = database.SaveSMTPSettings(ctx, admin.ID, domain.SMTPSettings{}, ""); err != nil {
		t.Fatal(err)
	}
	if loaded, _ = database.SMTPSettings(ctx); loaded.Host != "" {
		t.Fatalf("cleared settings %+v", loaded)
	}
}
