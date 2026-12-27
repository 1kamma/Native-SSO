package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"nativesso/internal/domain"
)

// Application access is shared by OIDC clients, SAML service providers and
// proxy applications. An application without settings, or with restricted
// false, is open to every active user; a restricted one only to its assigned
// users and to members (direct or through nested groups) of its assigned
// groups. An application can also require a stronger sign-in.

// New applications are private until explicitly assigned or opened.
func (s *Store) restrictNewApp(ctx context.Context, tx *sql.Tx, kind, id string) error {
	_, err := tx.ExecContext(ctx, s.query("INSERT INTO app_access_settings(app_kind,app_id,restricted,auth_requirement) VALUES($1,$2,true,'')"), kind, id)
	return err
}

func validAppKind(kind string) bool {
	return kind == domain.AppOIDC || kind == domain.AppSAML || kind == domain.AppProxy
}

func validRequirement(value string) bool {
	return value == domain.AuthAny || value == domain.AuthMFA || value == domain.AuthPasskey
}

// ListApps lists every application of every kind, ordered by name.
func (s *Store) ListApps(ctx context.Context) ([]domain.AppRef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT 'oidc',id,name,true FROM oidc_clients UNION ALL SELECT 'saml',id,name,active FROM saml_service_providers UNION ALL SELECT 'proxy',id,name,active FROM proxy_apps`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var apps []domain.AppRef
	for rows.Next() {
		var app domain.AppRef
		if err = rows.Scan(&app.Kind, &app.ID, &app.Name, &app.Active); err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	sort.SliceStable(apps, func(i, j int) bool { return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name) })
	return apps, rows.Err()
}

// App finds one application.
func (s *Store) App(ctx context.Context, kind, id string) (domain.AppRef, error) {
	if !validAppKind(kind) {
		return domain.AppRef{}, fmt.Errorf("unknown application kind")
	}
	table, active := map[string]string{domain.AppOIDC: "oidc_clients", domain.AppSAML: "saml_service_providers", domain.AppProxy: "proxy_apps"}[kind], "active"
	if kind == domain.AppOIDC {
		active = "true"
	}
	app := domain.AppRef{Kind: kind, ID: id}
	err := s.db.QueryRowContext(ctx, s.query(`SELECT name,`+active+` FROM `+table+` WHERE id=$1`), id).Scan(&app.Name, &app.Active)
	if errors.Is(err, sql.ErrNoRows) {
		return app, fmt.Errorf("application not found")
	}
	return app, err
}

// AppAccess returns an application's access settings and assignments.
func (s *Store) AppAccess(ctx context.Context, kind, id string) (domain.AppAccess, error) {
	app, err := s.App(ctx, kind, id)
	if err != nil {
		return domain.AppAccess{}, err
	}
	access := domain.AppAccess{AppRef: app}
	err = s.db.QueryRowContext(ctx, s.query(`SELECT restricted,auth_requirement FROM app_access_settings WHERE app_kind=$1 AND app_id=$2`), kind, id).Scan(&access.Restricted, &access.Requirement)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return domain.AppAccess{}, err
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT 'user',u.id,u.display_name||' (@'||u.username||')' FROM app_access_assignments a JOIN users u ON u.id=a.user_id WHERE a.app_kind=$1 AND a.app_id=$2
		UNION ALL SELECT 'group',g.id,g.name FROM app_access_assignments a JOIN groups g ON g.id=a.group_id WHERE a.app_kind=$1 AND a.app_id=$2`), kind, id)
	if err != nil {
		return domain.AppAccess{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var item domain.AppAssignment
		if err = rows.Scan(&item.SubjectKind, &item.SubjectID, &item.SubjectName); err != nil {
			return domain.AppAccess{}, err
		}
		access.Assignments = append(access.Assignments, item)
	}
	if access.Methods, err = s.appSignInMethods(ctx, kind, id); err != nil {
		return domain.AppAccess{}, err
	}
	sort.SliceStable(access.Assignments, func(i, j int) bool {
		if access.Assignments[i].SubjectKind != access.Assignments[j].SubjectKind {
			return access.Assignments[i].SubjectKind == "group"
		}
		return strings.ToLower(access.Assignments[i].SubjectName) < strings.ToLower(access.Assignments[j].SubjectName)
	})
	return access, rows.Err()
}

// ListAppAccess returns the access configuration of every application.
func (s *Store) ListAppAccess(ctx context.Context) ([]domain.AppAccess, error) {
	apps, err := s.ListApps(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]domain.AppAccess, 0, len(apps))
	for _, app := range apps {
		access, err := s.AppAccess(ctx, app.Kind, app.ID)
		if err != nil {
			return nil, err
		}
		result = append(result, access)
	}
	return result, nil
}

// SetAppAccessSettings chooses between open and assigned-only access and sets
// the sign-in strength the application requires.
func (s *Store) SetAppAccessSettings(ctx context.Context, actorID, kind, id string, restricted bool, requirement, remote string) error {
	if !validRequirement(requirement) {
		return fmt.Errorf("unknown sign-in requirement")
	}
	if _, err := s.App(ctx, kind, id); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO app_access_settings(app_kind,app_id,restricted,auth_requirement) VALUES($1,$2,$3,$4) ON CONFLICT(app_kind,app_id) DO UPDATE SET restricted=$3,auth_requirement=$4`), kind, id, restricted, requirement); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "app_access.settings_changed", remote, map[string]any{"app_kind": kind, "app_id": id, "restricted": restricted, "requirement": requirement})
}

// AddAppAssignment grants a user, or a group and its nested groups, access.
func (s *Store) AddAppAssignment(ctx context.Context, actorID, kind, id, subjectKind, subjectID, remote string) error {
	if _, err := s.App(ctx, kind, id); err != nil {
		return err
	}
	var column, table string
	switch subjectKind {
	case "user":
		column, table = "user_id", "users"
	case "group":
		column, table = "group_id", "groups"
	default:
		return fmt.Errorf("assign a user or a group")
	}
	var n int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM `+table+` WHERE id=$1`), subjectID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%s not found", subjectKind)
	}
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM app_access_assignments WHERE app_kind=$1 AND app_id=$2 AND `+column+`=$3`), kind, id, subjectID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO app_access_assignments(app_kind,app_id,`+column+`) VALUES($1,$2,$3)`), kind, id, subjectID); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "app_access.assigned", remote, map[string]any{"app_kind": kind, "app_id": id, "subject_kind": subjectKind, "subject_id": subjectID})
}

// RemoveAppAssignment withdraws a user's or group's assignment.
func (s *Store) RemoveAppAssignment(ctx context.Context, actorID, kind, id, subjectKind, subjectID, remote string) error {
	column := map[string]string{"user": "user_id", "group": "group_id"}[subjectKind]
	if column == "" {
		return fmt.Errorf("assign a user or a group")
	}
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM app_access_assignments WHERE app_kind=$1 AND app_id=$2 AND `+column+`=$3`), kind, id, subjectID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return fmt.Errorf("assignment not found")
	}
	return s.Audit(ctx, actorID, "app_access.unassigned", remote, map[string]any{"app_kind": kind, "app_id": id, "subject_kind": subjectKind, "subject_id": subjectID})
}

// deleteAppAccess removes an application's access configuration when the
// application itself is deleted.
func (s *Store) deleteAppAccess(ctx context.Context, exec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, kind, id string) error {
	for _, table := range []string{"app_access_assignments", "app_access_settings", "app_signin_methods", "app_scim_targets", "app_scim_links"} {
		if _, err := exec.ExecContext(ctx, s.query(`DELETE FROM `+table+` WHERE app_kind=$1 AND app_id=$2`), kind, id); err != nil {
			return err
		}
	}
	_, err := exec.ExecContext(ctx, s.query(`DELETE FROM app_endpoint_protection WHERE kind=$1 AND app_id=$2`), kind, id)
	return err
}

// CheckAppAccess decides whether a user may use an application and explains
// the decision: which assignment or group grants access, or why it is denied.
func (s *Store) CheckAppAccess(ctx context.Context, userID, kind, id string) (domain.AccessDecision, error) {
	access, err := s.AppAccess(ctx, kind, id)
	if err != nil {
		return domain.AccessDecision{}, err
	}
	return s.decide(ctx, userID, access)
}

func (s *Store) decide(ctx context.Context, userID string, access domain.AppAccess) (domain.AccessDecision, error) {
	decision := domain.AccessDecision{App: access.AppRef, Restricted: access.Restricted, Requirement: access.Requirement, Methods: access.Methods}
	var active bool
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT active FROM users WHERE id=$1`), userID).Scan(&active); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return decision, fmt.Errorf("user not found")
		}
		return decision, err
	}
	if !active {
		decision.Reasons = append(decision.Reasons, "The user account is disabled.")
		return decision, nil
	}
	if !access.Active {
		decision.Reasons = append(decision.Reasons, "The application is disabled.")
		return decision, nil
	}
	if !access.Restricted {
		decision.Allowed = true
		decision.Reasons = append(decision.Reasons, "The application is open to all users.")
		return decision, nil
	}
	direct, effective, err := s.userGroupSets(ctx, userID)
	if err != nil {
		return decision, err
	}
	for _, assignment := range access.Assignments {
		switch {
		case assignment.SubjectKind == "user" && assignment.SubjectID == userID:
			decision.Reasons = append(decision.Reasons, "Assigned directly.")
		case assignment.SubjectKind == "group" && direct[assignment.SubjectID]:
			decision.Reasons = append(decision.Reasons, "Member of group "+assignment.SubjectName+".")
		case assignment.SubjectKind == "group" && effective[assignment.SubjectID]:
			decision.Reasons = append(decision.Reasons, "Member of group "+assignment.SubjectName+" through a nested group.")
		}
	}
	decision.Allowed = len(decision.Reasons) > 0
	if !decision.Allowed {
		decision.Reasons = append(decision.Reasons, "The application is limited to assigned users and groups, and this user is not one of them.")
	}
	return decision, nil
}

// userGroupSets returns the groups a user belongs to directly, and all groups
// including those inherited through nesting.
func (s *Store) userGroupSets(ctx context.Context, userID string) (map[string]bool, map[string]bool, error) {
	direct, effective := map[string]bool{}, map[string]bool{}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT group_id FROM group_memberships WHERE user_id=$1`), userID)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, nil, err
		}
		direct[id] = true
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, s.query(effectiveGroupsCTE+`SELECT id FROM effective_groups`), userID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, nil, err
		}
		effective[id] = true
	}
	return direct, effective, rows.Err()
}

// UserAppAccess decides every application for one user.
func (s *Store) UserAppAccess(ctx context.Context, userID string) ([]domain.AccessDecision, error) {
	all, err := s.ListAppAccess(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]domain.AccessDecision, 0, len(all))
	for _, access := range all {
		decision, err := s.decide(ctx, userID, access)
		if err != nil {
			return nil, err
		}
		result = append(result, decision)
	}
	return result, nil
}

func (s *Store) appSignInMethods(ctx context.Context, kind, id string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT method FROM app_signin_methods WHERE app_kind=$1 AND app_id=$2 ORDER BY method`), kind, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var method string
		if err = rows.Scan(&method); err != nil {
			return nil, err
		}
		out = append(out, method)
	}
	return out, rows.Err()
}

// SignInMethods lists every way a user can sign in to NativeSSO, for choosing
// which ones an application accepts: local password, passkey, and each LDAP,
// RADIUS, social and SAML source.
func (s *Store) SignInMethods(ctx context.Context) ([]domain.SignInMethod, error) {
	methods := []domain.SignInMethod{{ID: "password", Label: "Password (local accounts)"}, {ID: "passkey", Label: "Passkey (WebAuthn)"}}
	ldap, err := s.ListLDAPSources(ctx)
	if err != nil {
		return nil, err
	}
	for _, src := range ldap {
		methods = append(methods, domain.SignInMethod{ID: "ldap:" + src.ID, Label: "LDAP: " + src.Name})
	}
	radius, err := s.ListRADIUSSources(ctx)
	if err != nil {
		return nil, err
	}
	for _, src := range radius {
		methods = append(methods, domain.SignInMethod{ID: "radius:" + src.ID, Label: "RADIUS: " + src.Name})
	}
	social, err := s.ListSocialSources(ctx, false)
	if err != nil {
		return nil, err
	}
	for _, src := range social {
		methods = append(methods, domain.SignInMethod{ID: "social:" + src.ID, Label: "Social: " + src.Name})
	}
	samlSources, err := s.ListSAMLSources(ctx, false)
	if err != nil {
		return nil, err
	}
	for _, src := range samlSources {
		methods = append(methods, domain.SignInMethod{ID: "saml:" + src.ID, Label: "SAML: " + src.Name})
	}
	return methods, nil
}

// SetAppSignInMethods limits the sign-in methods an application accepts. An
// empty list accepts every method.
func (s *Store) SetAppSignInMethods(ctx context.Context, actorID, kind, id string, methods []string, remote string) error {
	if _, err := s.App(ctx, kind, id); err != nil {
		return err
	}
	known, err := s.SignInMethods(ctx)
	if err != nil {
		return err
	}
	valid := map[string]bool{}
	for _, m := range known {
		valid[m.ID] = true
	}
	seen := map[string]bool{}
	var clean []string
	for _, m := range methods {
		m = strings.TrimSpace(m)
		if m == "" || seen[m] {
			continue
		}
		if !valid[m] {
			return fmt.Errorf("unknown sign-in method %q", m)
		}
		seen[m] = true
		clean = append(clean, m)
	}
	sort.Strings(clean)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM app_signin_methods WHERE app_kind=$1 AND app_id=$2`), kind, id); err != nil {
		return err
	}
	for _, m := range clean {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO app_signin_methods(app_kind,app_id,method) VALUES($1,$2,$3)`), kind, id, m); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "app_access.methods_changed", remote, map[string]any{"app_kind": kind, "app_id": id, "methods": clean})
}

// PasswordSource names what checked a user's password: "ldap:<id>" or
// "radius:<id>" for directory-backed accounts, otherwise "password".
func (s *Store) PasswordSource(ctx context.Context, userID string) string {
	if src, err := s.ExternalLDAPSourceForUser(ctx, userID); err == nil {
		return "ldap:" + src.ID
	}
	if src, err := s.ExternalRADIUSSourceForUser(ctx, userID); err == nil {
		return "radius:" + src.ID
	}
	return "password"
}
