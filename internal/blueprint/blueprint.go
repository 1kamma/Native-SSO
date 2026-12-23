// Package blueprint applies declarative configuration files (YAML or JSON) to
// a NativeSSO installation. Applying is idempotent and additive: it creates
// what is missing, updates what it safely can, and never deletes anything.
package blueprint

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"nativesso/internal/domain"
	"nativesso/internal/store"
)

type Document struct {
	Version       int            `yaml:"version"`
	Groups        []Group        `yaml:"groups"`
	Roles         []Role         `yaml:"roles"`
	Applications  []Application  `yaml:"applications"`
	SAMLProviders []SAMLProvider `yaml:"saml_providers"`
	ProxyApps     []ProxyApp     `yaml:"proxy_apps"`
	Notifications []Notification `yaml:"notification_rules"`
}

type Group struct {
	Name, Description string
	Members           []string `yaml:"members"`  // usernames
	Children          []string `yaml:"children"` // group names nested inside this one
}

type Role struct {
	Name, Description string
	// Permissions may be scoped: "applications.write@application:Wiki" or "groups.read@group:Staff".
	Permissions []string `yaml:"permissions"`
	Groups      []string `yaml:"groups"` // groups the role is assigned to
}

type Application struct {
	Name         string
	Type         string           `yaml:"type"` // confidential (default) or public
	RedirectURIs []string         `yaml:"redirect_uris"`
	Claims       map[string]Claim `yaml:"claims"`
}

type Claim struct{ Source, Value string }

type SAMLProvider struct {
	Name     string
	EntityID string `yaml:"entity_id"`
	ACSURL   string `yaml:"acs_url"`
	NameID   string `yaml:"name_id_format"`
	SLOURL   string `yaml:"slo_url"`
}

type ProxyApp struct {
	Name          string
	ExternalURL   string `yaml:"external_url"`
	Mode          string
	UpstreamURL   string `yaml:"upstream_url"`
	RequiredGroup string `yaml:"required_group"`
	SessionHours  int    `yaml:"session_hours"`
}

type Notification struct {
	Name, Events, Channel, Target, Secret string
}

// Action is one line of the report.
type Action struct {
	Kind, Name, Result, Detail string
}

// Report lists what an apply did (or would do with DryRun).
type Report struct {
	Actions []Action
	// Secrets holds client secrets generated for new confidential applications,
	// by application name. They are shown once and cannot be recovered.
	Secrets map[string]string
}

func (r *Report) add(kind, name, result, detail string) {
	r.Actions = append(r.Actions, Action{kind, name, result, detail})
}

// Parse reads and validates a document. Unknown fields are errors, so typos
// do not silently do nothing.
func Parse(data []byte) (Document, error) {
	var doc Document
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return Document{}, fmt.Errorf("invalid blueprint: %w", err)
	}
	if doc.Version != 1 {
		return Document{}, fmt.Errorf("blueprint version must be 1")
	}
	seen := map[string]bool{}
	dup := func(kind, name string) error {
		key := kind + "\x00" + strings.ToLower(name)
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("a %s has no name", kind)
		}
		if seen[key] {
			return fmt.Errorf("%s %q is defined twice", kind, name)
		}
		seen[key] = true
		return nil
	}
	for _, g := range doc.Groups {
		if err := dup("group", g.Name); err != nil {
			return Document{}, err
		}
	}
	for _, r := range doc.Roles {
		if err := dup("role", r.Name); err != nil {
			return Document{}, err
		}
	}
	for _, a := range doc.Applications {
		if err := dup("application", a.Name); err != nil {
			return Document{}, err
		}
	}
	for _, p := range doc.ProxyApps {
		if err := dup("proxy app", p.Name); err != nil {
			return Document{}, err
		}
	}
	for _, n := range doc.Notifications {
		if err := dup("notification rule", n.Name); err != nil {
			return Document{}, err
		}
	}
	return doc, nil
}

// Apply reconciles the installation with doc. With dryRun nothing is written.
func Apply(ctx context.Context, db *store.Store, doc Document, actorID string, dryRun bool) (Report, error) {
	rep := Report{Secrets: map[string]string{}}
	groupIDs := map[string]string{}
	loadGroups := func() error {
		list, err := db.ListGroups(ctx)
		if err != nil {
			return err
		}
		for _, g := range list {
			groupIDs[strings.ToLower(g.Name)] = g.ID
		}
		return nil
	}
	if err := loadGroups(); err != nil {
		return rep, err
	}

	// ---- groups ----
	for _, g := range doc.Groups {
		if _, ok := groupIDs[strings.ToLower(g.Name)]; ok {
			rep.add("group", g.Name, "unchanged", "")
		} else {
			rep.add("group", g.Name, "created", "")
			if !dryRun {
				if err := db.CreateGroup(ctx, actorID, g.Name, g.Description, "blueprint"); err != nil {
					return rep, fmt.Errorf("group %q: %w", g.Name, err)
				}
			}
		}
	}
	if !dryRun {
		if err := loadGroups(); err != nil {
			return rep, err
		}
	}
	for _, g := range doc.Groups {
		id := groupIDs[strings.ToLower(g.Name)]
		for _, username := range g.Members {
			u, err := db.UserByUsername(ctx, username)
			if err != nil {
				return rep, fmt.Errorf("group %q member: %w", g.Name, err)
			}
			rep.add("membership", g.Name+" ← "+username, "ensured", "")
			if !dryRun && id != "" {
				if err = db.AddGroupMember(ctx, actorID, id, u.ID, "blueprint"); err != nil {
					return rep, err
				}
			}
		}
		for _, child := range g.Children {
			cid, ok := groupIDs[strings.ToLower(child)]
			if !ok && !dryRun {
				return rep, fmt.Errorf("group %q: child group %q is not defined", g.Name, child)
			}
			rep.add("nesting", g.Name+" ⊃ "+child, "ensured", "")
			if !dryRun && id != "" {
				if err := db.AddGroupChild(ctx, actorID, id, cid, "blueprint"); err != nil {
					return rep, fmt.Errorf("nesting %q in %q: %w", child, g.Name, err)
				}
			}
		}
	}

	// ---- OIDC applications ----
	clients, err := db.ListOIDCClients(ctx)
	if err != nil {
		return rep, err
	}
	clientByName := map[string]domain.OIDCClient{}
	for _, c := range clients {
		clientByName[strings.ToLower(c.Name)] = c
	}
	for _, a := range doc.Applications {
		existing, ok := clientByName[strings.ToLower(a.Name)]
		var id string
		switch {
		case !ok:
			rep.add("application", a.Name, "created", a.Type)
			if !dryRun {
				c, secret, err := db.CreateOIDCClient(ctx, actorID, a.Name, a.RedirectURIs, a.Type != "public", "blueprint")
				if err != nil {
					return rep, fmt.Errorf("application %q: %w", a.Name, err)
				}
				id = c.ID
				if secret != "" {
					rep.Secrets[a.Name] = secret
				}
				clientByName[strings.ToLower(a.Name)] = c
			}
		default:
			id = existing.ID
			if sameSet(existing.RedirectURIs, a.RedirectURIs) {
				rep.add("application", a.Name, "unchanged", "")
			} else {
				rep.add("application", a.Name, "updated", "redirect URIs")
				if !dryRun {
					if err := db.UpdateOIDCClient(ctx, actorID, id, a.Name, a.RedirectURIs, "blueprint"); err != nil {
						return rep, fmt.Errorf("application %q: %w", a.Name, err)
					}
				}
			}
		}
		names := make([]string, 0, len(a.Claims))
		for n := range a.Claims {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, claim := range names {
			rep.add("claim", a.Name+" / "+claim, "ensured", a.Claims[claim].Source)
			if !dryRun && id != "" {
				if err := db.SetClaimMapping(ctx, actorID, id, claim, a.Claims[claim].Source, a.Claims[claim].Value, "blueprint"); err != nil {
					return rep, fmt.Errorf("claim %q of %q: %w", claim, a.Name, err)
				}
			}
		}
	}

	// ---- roles ----
	roles, err := db.ListRoles(ctx)
	if err != nil {
		return rep, err
	}
	roleByName := map[string]domain.Role{}
	for _, r := range roles {
		roleByName[strings.ToLower(r.Name)] = r
	}
	resolve := func(perm string) (string, error) {
		p, ref, scoped := strings.Cut(perm, "@")
		if !scoped {
			return perm, nil
		}
		kind, name, ok := strings.Cut(ref, ":")
		if !ok {
			return "", fmt.Errorf("invalid scoped permission %q", perm)
		}
		switch kind {
		case "application":
			if c, ok := clientByName[strings.ToLower(name)]; ok {
				return p + "@application:" + c.ID, nil
			}
		case "group":
			if id, ok := groupIDs[strings.ToLower(name)]; ok {
				return p + "@group:" + id, nil
			}
		}
		if dryRun {
			return perm, nil
		}
		return "", fmt.Errorf("permission %q refers to unknown %s %q", perm, kind, name)
	}
	for _, r := range doc.Roles {
		perms := make([]string, 0, len(r.Permissions))
		for _, p := range r.Permissions {
			rp, err := resolve(p)
			if err != nil {
				return rep, fmt.Errorf("role %q: %w", r.Name, err)
			}
			perms = append(perms, rp)
		}
		existing, ok := roleByName[strings.ToLower(r.Name)]
		roleID := existing.ID
		if !ok {
			rep.add("role", r.Name, "created", strings.Join(r.Permissions, ", "))
			if !dryRun {
				if err := db.CreateRole(ctx, actorID, r.Name, r.Description, perms, "blueprint"); err != nil {
					return rep, fmt.Errorf("role %q: %w", r.Name, err)
				}
				fresh, _ := db.ListRoles(ctx)
				for _, x := range fresh {
					if strings.EqualFold(x.Name, r.Name) {
						roleID = x.ID
					}
				}
			}
		} else if !sameSet(existing.Permissions, perms) {
			// permissions of an existing role are never rewritten automatically
			rep.add("role", r.Name, "skipped", "exists with different permissions; edit it in the admin interface")
		} else {
			rep.add("role", r.Name, "unchanged", "")
		}
		for _, g := range r.Groups {
			gid, ok := groupIDs[strings.ToLower(g)]
			if !ok && !dryRun {
				return rep, fmt.Errorf("role %q assigned to unknown group %q", r.Name, g)
			}
			rep.add("assignment", r.Name+" → "+g, "ensured", "")
			if !dryRun && roleID != "" {
				if err := db.AssignRole(ctx, actorID, roleID, "group", gid, "blueprint"); err != nil {
					return rep, err
				}
			}
		}
	}

	// ---- SAML providers ----
	sps, err := db.ListSAMLServiceProviders(ctx)
	if err != nil {
		return rep, err
	}
	spByEntity := map[string]domain.SAMLServiceProvider{}
	for _, sp := range sps {
		spByEntity[sp.EntityID] = sp
	}
	for _, sp := range doc.SAMLProviders {
		format := sp.NameID
		if format == "" {
			format = "email"
		}
		existing, ok := spByEntity[sp.EntityID]
		if !ok {
			rep.add("saml provider", sp.Name, "created", sp.EntityID)
			if !dryRun {
				if err := db.CreateSAMLServiceProvider(ctx, actorID, sp.EntityID, sp.Name, sp.ACSURL, format, "blueprint"); err != nil {
					return rep, fmt.Errorf("saml provider %q: %w", sp.Name, err)
				}
			}
		} else {
			rep.add("saml provider", sp.Name, "unchanged", "")
		}
		if sp.SLOURL != "" && !dryRun {
			id := existing.ID
			if !ok {
				if fresh, ferr := db.SAMLServiceProviderByEntityID(ctx, sp.EntityID); ferr == nil {
					id = fresh.ID
				}
			}
			if id != "" && existing.SLOURL != sp.SLOURL {
				if err := db.SetSAMLServiceProviderSecurity(ctx, actorID, id, sp.SLOURL, existing.SigningCertPEM, "blueprint"); err != nil {
					return rep, err
				}
			}
		}
	}

	// ---- proxy applications ----
	apps, err := db.ListProxyApps(ctx)
	if err != nil {
		return rep, err
	}
	proxyByName := map[string]bool{}
	for _, a := range apps {
		proxyByName[strings.ToLower(a.Name)] = true
	}
	for _, p := range doc.ProxyApps {
		if proxyByName[strings.ToLower(p.Name)] {
			rep.add("proxy app", p.Name, "unchanged", "")
			continue
		}
		rep.add("proxy app", p.Name, "created", p.ExternalURL)
		if dryRun {
			continue
		}
		gid := ""
		if p.RequiredGroup != "" {
			var ok bool
			if gid, ok = groupIDs[strings.ToLower(p.RequiredGroup)]; !ok {
				return rep, fmt.Errorf("proxy app %q: unknown group %q", p.Name, p.RequiredGroup)
			}
		}
		if err := db.CreateProxyApp(ctx, actorID, domain.ProxyApp{Name: p.Name, ExternalURL: p.ExternalURL, Mode: p.Mode, UpstreamURL: p.UpstreamURL, RequiredGroupID: gid, SessionHours: p.SessionHours}, "", "blueprint"); err != nil {
			return rep, fmt.Errorf("proxy app %q: %w", p.Name, err)
		}
	}

	// ---- notification rules ----
	rules, err := db.ListNotificationRules(ctx)
	if err != nil {
		return rep, err
	}
	ruleByName := map[string]bool{}
	for _, r := range rules {
		ruleByName[strings.ToLower(r.Name)] = true
	}
	for _, n := range doc.Notifications {
		if ruleByName[strings.ToLower(n.Name)] {
			rep.add("notification rule", n.Name, "unchanged", "")
			continue
		}
		rep.add("notification rule", n.Name, "created", n.Events)
		if !dryRun {
			if err := db.CreateNotificationRule(ctx, actorID, n.Name, n.Events, n.Channel, n.Target, n.Secret, "blueprint"); err != nil {
				return rep, fmt.Errorf("notification rule %q: %w", n.Name, err)
			}
		}
	}
	return rep, nil
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}
