package blueprint

import (
	"context"
	"nativesso/internal/domain"
	"strings"
	"testing"

	"nativesso/internal/store"
	"nativesso/internal/testdb"
)

func newDB(t *testing.T) (*store.Store, string) {
	t.Helper()
	ctx := context.Background()
	db := testdb.Open(t)
	var err error
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = db.CreateInitialAdmin(ctx, "admin", "a@example.com", "Admin", "correct horse battery staple", ""); err != nil {
		t.Fatal(err)
	}
	if err = db.CreateUser(ctx, "", "alice", "alice@example.com", "Alice", "alice original password", ""); err != nil {
		t.Fatal(err)
	}
	return db, "admin"
}

const sample = `
version: 1
groups:
  - name: Staff
    description: All staff
    members: [alice]
  - name: Engineering
    children: [Staff]
applications:
  - name: Wiki
    type: confidential
    redirect_uris: ["https://wiki.example.com/callback"]
    claims:
      department: {source: static, value: physics}
      roles: {source: groups}
  - name: Mobile
    type: public
    redirect_uris: ["https://mobile.example.com/cb"]
roles:
  - name: Wiki admins
    permissions: ["applications.write@application:Wiki", "groups.read"]
    groups: [Engineering]
saml_providers:
  - name: Payroll
    entity_id: https://payroll.example.com/metadata
    acs_url: https://payroll.example.com/acs
    slo_url: https://payroll.example.com/slo
proxy_apps:
  - name: Grafana
    external_url: https://grafana.example.com
    mode: forward
    required_group: Staff
notification_rules:
  - name: Ops alerts
    events: "auth.*"
    channel: email
    target: ops@example.com
`

func TestApplyIsIdempotentAndAdditive(t *testing.T) {
	ctx := context.Background()
	db, _ := newDB(t)
	doc, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}

	// a dry run changes nothing
	rep, err := Apply(ctx, db, doc, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if groups, _ := db.ListGroups(ctx); len(groups) != 0 {
		t.Fatal("dry run created groups")
	}
	created := 0
	for _, a := range rep.Actions {
		if a.Result == "created" {
			created++
		}
	}
	if created < 8 || len(rep.Secrets) != 0 {
		t.Errorf("dry-run plan: %d creations, secrets %v", created, rep.Secrets)
	}

	rep, err = Apply(ctx, db, doc, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Secrets["Wiki"] == "" || rep.Secrets["Mobile"] != "" {
		t.Errorf("secrets: %v", rep.Secrets)
	}
	groups, _ := db.ListGroups(ctx)
	if len(groups) != 2 {
		t.Fatalf("groups: %v", groups)
	}
	for _, g := range groups {
		if g.Name == "Staff" && len(g.Members) != 1 {
			t.Errorf("membership not applied: %v", g)
		}
		if g.Name == "Engineering" && len(g.Children) != 1 {
			t.Errorf("nesting not applied: %v", g)
		}
	}
	clients, _ := db.ListOIDCClients(ctx)
	var wiki string
	for _, c := range clients {
		if c.Name == "Wiki" {
			wiki = c.ID
			if len(c.ClaimMappings) != 2 {
				t.Errorf("claim mappings: %v", c.ClaimMappings)
			}
		}
	}
	roles, _ := db.ListRoles(ctx)
	if len(roles) != 1 || len(roles[0].Assignments) != 1 {
		t.Fatalf("roles: %#v", roles)
	}
	foundScoped := false
	for _, p := range roles[0].Permissions {
		if p == "applications.write@application:"+wiki {
			foundScoped = true
		}
	}
	if !foundScoped {
		t.Errorf("scoped permission was not resolved to the application ID: %v", roles[0].Permissions)
	}
	if sps, _ := db.ListSAMLServiceProviders(ctx); len(sps) != 1 || sps[0].SLOURL != "https://payroll.example.com/slo" {
		t.Errorf("saml: %v", sps)
	}
	// A proxy app's required group becomes a group assignment in application access.
	if apps, _ := db.ListProxyApps(ctx); len(apps) != 1 {
		t.Errorf("proxy: %v", apps)
	} else if access, err := db.AppAccess(ctx, domain.AppProxy, apps[0].ID); err != nil || !access.Restricted || len(access.Assignments) != 1 || access.Assignments[0].SubjectName != "Staff" {
		t.Errorf("proxy access: %+v %v", access, err)
	}
	if rules, _ := db.ListNotificationRules(ctx); len(rules) != 1 {
		t.Errorf("rules: %v", rules)
	}

	// applying again changes nothing and produces no new secrets
	rep, err = Apply(ctx, db, doc, "", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range rep.Actions {
		if a.Result == "created" || a.Result == "updated" || a.Result == "skipped" {
			t.Errorf("second apply was not a no-op: %+v", a)
		}
	}
	if len(rep.Secrets) != 0 {
		t.Error("a second apply issued new secrets")
	}
	if groups, _ = db.ListGroups(ctx); len(groups) != 2 {
		t.Error("duplicate groups")
	}

	// redirect URIs are reconciled, a role with different permissions is left alone and reported
	changed := strings.Replace(sample, `"https://wiki.example.com/callback"`, `"https://wiki.example.com/new"`, 1)
	changed = strings.Replace(changed, `"groups.read"]`, `"groups.write"]`, 1)
	doc2, _ := Parse([]byte(changed))
	rep, err = Apply(ctx, db, doc2, "", false)
	if err != nil {
		t.Fatal(err)
	}
	var updated, skipped bool
	for _, a := range rep.Actions {
		if a.Kind == "application" && a.Result == "updated" {
			updated = true
		}
		if a.Kind == "role" && a.Result == "skipped" {
			skipped = true
		}
	}
	if !updated || !skipped {
		t.Errorf("expected an update and a skipped role: %+v", rep.Actions)
	}
	clients, _ = db.ListOIDCClients(ctx)
	for _, c := range clients {
		if c.Name == "Wiki" && c.RedirectURIs[0] != "https://wiki.example.com/new" {
			t.Errorf("redirect not updated: %v", c.RedirectURIs)
		}
	}
	roles, _ = db.ListRoles(ctx)
	for _, p := range roles[0].Permissions {
		if p == "groups.write" {
			t.Error("an existing role's permissions were rewritten")
		}
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	for name, text := range map[string]string{
		"wrong version":   "version: 2\n",
		"typo in field":   "version: 1\ngroups:\n  - name: A\n    memberz: [x]\n",
		"unknown section": "version: 1\ngrups: []\n",
		"duplicate group": "version: 1\ngroups:\n  - name: A\n  - name: a\n",
		"missing name":    "version: 1\ngroups:\n  - description: x\n",
		"not yaml":        "version: 1\ngroups: [\n",
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Parse([]byte(`{"version": 1, "groups": [{"name": "FromJSON"}]}`)); err != nil {
		t.Errorf("JSON input: %v", err)
	}
}

func TestApplyReportsUnknownReferences(t *testing.T) {
	ctx := context.Background()
	db, _ := newDB(t)
	for name, text := range map[string]string{
		"unknown member":   "version: 1\ngroups:\n  - name: G\n    members: [nobody]\n",
		"unknown scope":    "version: 1\nroles:\n  - name: R\n    permissions: [\"applications.read@application:Ghost\"]\n",
		"unknown group":    "version: 1\nroles:\n  - name: R\n    permissions: [\"groups.read\"]\n    groups: [Ghost]\n",
		"proxy bad group":  "version: 1\nproxy_apps:\n  - name: P\n    external_url: https://p.example.com\n    mode: forward\n    required_group: Ghost\n",
		"invalid redirect": "version: 1\napplications:\n  - name: A\n    redirect_uris: [\"javascript:alert(1)\"]\n",
	} {
		doc, err := Parse([]byte(text))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err = Apply(ctx, db, doc, "", false); err == nil {
			t.Errorf("%s: apply succeeded", name)
		}
	}
}
