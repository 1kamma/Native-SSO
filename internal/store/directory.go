package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
)

var allowedPermissions = map[string]bool{
	"users.read": true, "users.write": true,
	"groups.read": true, "groups.write": true,
	"applications.read": true, "applications.write": true,
	"service-accounts.read": true, "service-accounts.write": true,
	"audit.read": true, "tasks.manage": true, "scim.manage": true, "social.manage": true, "proxy.manage": true, "branding.manage": true, "pki.admin": true, "pki.request": true, "pki.approve": true, "pki.read": true, "notifications.manage": true, "roles.manage": true, "policies.manage": true, "ldap.manage": true, "radius.manage": true, "sources.sync": true,
}

func (s *Store) ListGroups(ctx context.Context) ([]domain.Group, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT g.id,g.name,COALESCE(p.description,''),g.created_at,
        (SELECT COUNT(*) FROM group_memberships m WHERE m.group_id=g.id),
        (SELECT COUNT(*) FROM group_parents n WHERE n.parent_group_id=g.id),
        EXISTS (SELECT 1 FROM admin_groups a WHERE a.group_id=g.id)
        FROM groups g LEFT JOIN group_profiles p ON p.group_id=g.id ORDER BY lower(g.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []domain.Group
	for rows.Next() {
		var group domain.Group
		if err = rows.Scan(&group.ID, &group.Name, &group.Description, &group.CreatedAt, &group.MemberCount, &group.ChildCount, &group.AdminGroup); err != nil {
			return nil, err
		}
		groups = append(groups, group)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range groups {
		if groups[i].Members, err = s.refs(ctx, `SELECT u.id,u.username FROM group_memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=$1 ORDER BY lower(u.username)`, groups[i].ID); err != nil {
			return nil, err
		}
		if groups[i].Children, err = s.refs(ctx, `SELECT g.id,g.name FROM group_parents p JOIN groups g ON g.id=p.child_group_id WHERE p.parent_group_id=$1 ORDER BY lower(g.name)`, groups[i].ID); err != nil {
			return nil, err
		}
	}
	return groups, nil
}

func (s *Store) refs(ctx context.Context, statement, arg string) ([]domain.Ref, error) {
	rows, err := s.db.QueryContext(ctx, s.query(statement), arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Ref
	for rows.Next() {
		var r domain.Ref
		if err = rows.Scan(&r.ID, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RemoveGroupMember removes a direct membership.
func (s *Store) RemoveGroupMember(ctx context.Context, actorID, groupID, userID, remote string) error {
	if err := s.requireGroupChange(ctx, groupID); err != nil {
		return err
	}
	// A directory group is changed in the directory first, so a refusal leaves both sides as they were.
	sourceID, err := s.writeLDAPMember(ctx, groupID, userID, false)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM group_memberships WHERE group_id=$1 AND user_id=$2`), groupID, userID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return fmt.Errorf("membership not found")
	}
	// The group may have granted rights (a role or administrator status) that the user's tokens were minted under.
	if err = s.revokeUserAPITokens(ctx, userID); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "group.member_removed", remote, withSource(map[string]any{"group_id": groupID, "user_id": userID}, sourceID))
}

// RemoveGroupChild removes a nesting link between two groups.
func (s *Store) RemoveGroupChild(ctx context.Context, actorID, parentID, childID, remote string) error {
	if err := s.requireGroupChange(ctx, parentID); err != nil {
		return err
	}
	sourceID, err := s.writeLDAPChild(ctx, parentID, childID, false)
	if err != nil {
		return err
	}
	// Members of the child group may lose what the parent granted: end their tokens before the link goes.
	if err = s.revokeGroupAPITokens(ctx, childID); err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM group_parents WHERE parent_group_id=$1 AND child_group_id=$2`), parentID, childID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return fmt.Errorf("nesting link not found")
	}
	return s.Audit(ctx, actorID, "group.child_removed", remote, withSource(map[string]any{"parent_group_id": parentID, "child_group_id": childID}, sourceID))
}

// withSource records which directory a change was also written to.
func withSource(payload map[string]any, sourceID string) map[string]any {
	if sourceID != "" {
		payload["ldap_source_id"] = sourceID
	}
	return payload
}

// DeleteRole removes a role; its permissions and assignments cascade.
func (s *Store) DeleteRole(ctx context.Context, actorID, roleID, remote string) error {
	if err := s.requireRoleCovered(ctx, roleID); err != nil {
		return err
	}
	// Everyone who held the role loses its permissions, so their personal tokens end too (as in UnassignRole).
	// The assignments cascade with the role, so who held it is read first.
	var userIDs, groupIDs []string
	for statement, target := range map[string]*[]string{
		`SELECT user_id FROM user_roles WHERE role_id=$1`:   &userIDs,
		`SELECT group_id FROM group_roles WHERE role_id=$1`: &groupIDs,
	} {
		rows, err := s.db.QueryContext(ctx, s.query(statement), roleID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			*target = append(*target, id)
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}
	for _, id := range userIDs {
		if err := s.revokeUserAPITokens(ctx, id); err != nil {
			return err
		}
	}
	for _, id := range groupIDs {
		if err := s.revokeGroupAPITokens(ctx, id); err != nil {
			return err
		}
	}
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM roles WHERE id=$1`), roleID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("role not found")
	}
	return s.Audit(ctx, actorID, "role.deleted", remote, map[string]any{"role_id": roleID})
}

// UnassignRole removes a role from a user, group or service account.
func (s *Store) UnassignRole(ctx context.Context, actorID, roleID, subjectType, subjectID, remote string) error {
	if err := s.requireRoleCovered(ctx, roleID); err != nil {
		return err
	}
	var statement string
	switch subjectType {
	case "user":
		statement = `DELETE FROM user_roles WHERE user_id=$1 AND role_id=$2`
	case "group":
		statement = `DELETE FROM group_roles WHERE group_id=$1 AND role_id=$2`
	case "service_account":
		statement = `DELETE FROM service_account_roles WHERE service_account_id=$1 AND role_id=$2`
	default:
		return fmt.Errorf("invalid role subject")
	}
	result, err := s.db.ExecContext(ctx, s.query(statement), subjectID, roleID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return fmt.Errorf("role assignment not found")
	}
	// Whoever held the role loses its permissions; tokens minted under them end too. (Service-account tokens are
	// a different credential and are not touched.)
	switch subjectType {
	case "user":
		if err = s.revokeUserAPITokens(ctx, subjectID); err != nil {
			return err
		}
	case "group":
		if err = s.revokeGroupAPITokens(ctx, subjectID); err != nil {
			return err
		}
	}
	return s.Audit(ctx, actorID, "role.unassigned", remote, map[string]any{"role_id": roleID, "subject_type": subjectType, "subject_id": subjectID})
}

// SetServiceAccountActive disables or re-enables a service account.
func (s *Store) SetServiceAccountActive(ctx context.Context, actorID, id string, active bool, remote string) error {
	if active { // re-enabling restores everything the account can do
		if err := s.requireServiceAccountCovered(ctx, id); err != nil {
			return err
		}
	}
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE service_accounts SET active=$1 WHERE id=$2`), active, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("service account not found")
	}
	event := "service_account.disabled"
	if active {
		event = "service_account.enabled"
	}
	return s.Audit(ctx, actorID, event, remote, map[string]any{"service_account_id": id})
}

// RotateServiceAccountToken replaces the token, which revokes the old one at once.
func (s *Store) issueServiceToken(ctx context.Context, tx *sql.Tx, id string) (time.Time, error) {
	now := time.Now().UTC()
	expiry := now.Add(90 * 24 * time.Hour)
	_, err := tx.ExecContext(ctx, s.query("INSERT INTO service_token_lifetime(account_id,issued_at,expires_at) VALUES($1,$2,$3) ON CONFLICT(account_id) DO UPDATE SET issued_at=excluded.issued_at,expires_at=excluded.expires_at,last_used_at=NULL"), id, now, expiry)
	return expiry, err
}

func (s *Store) RotateServiceAccountToken(ctx context.Context, actorID, id, remote string) (string, error) {
	// A new token is a new way to act as the account, so only someone who holds the account's rights may mint it.
	if err := s.requireServiceAccountCovered(ctx, id); err != nil {
		return "", err
	}
	token, err := randomToken(48)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(token))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, s.query(`UPDATE service_accounts SET token_hash=$1 WHERE id=$2`), digest[:], id)
	if err != nil {
		return "", err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return "", fmt.Errorf("service account not found")
	}
	if _, err = s.issueServiceToken(ctx, tx, id); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	_ = s.Audit(ctx, actorID, "service_account.token_rotated", remote, map[string]any{"service_account_id": id})
	return token, nil
}

func (s *Store) CreateGroup(ctx context.Context, actorID, name, description, remote string) error {
	name, description = strings.TrimSpace(name), strings.TrimSpace(description)
	if name == "" {
		return fmt.Errorf("group name is required")
	}
	if strings.ContainsAny(name, ",\r\n") {
		return fmt.Errorf("group names cannot contain commas or line breaks")
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if taken, takenErr := nameTaken(ctx, tx, "groups", "name", name, id); takenErr != nil {
		return takenErr
	} else if taken {
		return fmt.Errorf("a group with a name that looks the same already exists")
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO groups(id,name) VALUES($1,$2)`), id, name); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO group_profiles(group_id,description) VALUES($1,$2)`), id, description); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "group.created", remote, map[string]any{"group_id": id, "name": name})
}

func (s *Store) AddGroupMember(ctx context.Context, actorID, groupID, userID, remote string) error {
	if err := s.requireGroupChange(ctx, groupID); err != nil {
		return err
	}
	sourceID, err := s.writeLDAPMember(ctx, groupID, userID, true)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, s.query(`INSERT INTO group_memberships(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING`), userID, groupID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed > 0 {
		return s.Audit(ctx, actorID, "group.member_added", remote, withSource(map[string]any{"group_id": groupID, "user_id": userID}, sourceID))
	}
	return nil
}

func (s *Store) AddGroupChild(ctx context.Context, actorID, parentID, childID, remote string) error {
	if err := s.requireGroupChange(ctx, parentID); err != nil {
		return err
	}
	if parentID == childID || parentID == "" || childID == "" {
		return fmt.Errorf("a group cannot contain itself")
	}
	var exists int
	err := s.db.QueryRowContext(ctx, s.query(`WITH RECURSIVE descendants(id) AS (
        SELECT child_group_id FROM group_parents WHERE parent_group_id=$1
        UNION SELECT p.child_group_id FROM group_parents p JOIN descendants d ON p.parent_group_id=d.id
    ) SELECT COUNT(*) FROM descendants WHERE id=$2`), childID, parentID).Scan(&exists)
	if err != nil {
		return err
	}
	if exists > 0 {
		return fmt.Errorf("group nesting would create a cycle")
	}
	sourceID, err := s.writeLDAPChild(ctx, parentID, childID, true)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO group_parents(parent_group_id,child_group_id) VALUES($1,$2) ON CONFLICT DO NOTHING`), parentID, childID)
	if err == nil {
		_ = s.Audit(ctx, actorID, "group.child_added", remote, withSource(map[string]any{"parent_group_id": parentID, "child_group_id": childID}, sourceID))
	}
	return err
}

func (s *Store) ListRoles(ctx context.Context) ([]domain.Role, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.id,r.name,r.description,r.created_at,
        (SELECT COUNT(*) FROM user_roles u WHERE u.role_id=r.id),
        (SELECT COUNT(*) FROM group_roles g WHERE g.role_id=r.id)
        FROM roles r ORDER BY lower(r.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var roles []domain.Role
	for rows.Next() {
		var role domain.Role
		if err = rows.Scan(&role.ID, &role.Name, &role.Description, &role.CreatedAt, &role.UserCount, &role.GroupCount); err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for index := range roles {
		permissionRows, queryErr := s.db.QueryContext(ctx, s.query(`SELECT permission FROM role_permissions WHERE role_id=$1 ORDER BY permission`), roles[index].ID)
		if queryErr != nil {
			return nil, queryErr
		}
		for permissionRows.Next() {
			var permission string
			if queryErr = permissionRows.Scan(&permission); queryErr != nil {
				permissionRows.Close()
				return nil, queryErr
			}
			roles[index].Permissions = append(roles[index].Permissions, permission)
		}
		queryErr = permissionRows.Err()
		permissionRows.Close()
		if queryErr != nil {
			return nil, queryErr
		}
		assignRows, queryErr := s.db.QueryContext(ctx, s.query(`SELECT 'user',u.id,u.username FROM user_roles x JOIN users u ON u.id=x.user_id WHERE x.role_id=$1
			UNION ALL SELECT 'group',g.id,g.name FROM group_roles x JOIN groups g ON g.id=x.group_id WHERE x.role_id=$1
			UNION ALL SELECT 'service_account',a.id,a.name FROM service_account_roles x JOIN service_accounts a ON a.id=x.service_account_id WHERE x.role_id=$1`), roles[index].ID)
		if queryErr != nil {
			return nil, queryErr
		}
		for assignRows.Next() {
			var a domain.RoleAssignment
			if queryErr = assignRows.Scan(&a.SubjectType, &a.SubjectID, &a.Name); queryErr != nil {
				assignRows.Close()
				return nil, queryErr
			}
			roles[index].Assignments = append(roles[index].Assignments, a)
		}
		queryErr = assignRows.Err()
		assignRows.Close()
		if queryErr != nil {
			return nil, queryErr
		}
		scopeRows, queryErr := s.db.QueryContext(ctx, s.query(`SELECT permission,resource_kind,resource_id FROM role_permission_scopes WHERE role_id=$1 ORDER BY permission,resource_kind,resource_id`), roles[index].ID)
		if queryErr != nil {
			return nil, queryErr
		}
		for scopeRows.Next() {
			var g scopedPermission
			if queryErr = scopeRows.Scan(&g.permission, &g.kind, &g.id); queryErr != nil {
				scopeRows.Close()
				return nil, queryErr
			}
			roles[index].Permissions = append(roles[index].Permissions, g.String())
		}
		queryErr = scopeRows.Err()
		scopeRows.Close()
		if queryErr != nil {
			return nil, queryErr
		}
	}
	return roles, nil
}

func (s *Store) CreateRole(ctx context.Context, actorID, name, description string, permissions []string, remote string) error {
	name, description = strings.TrimSpace(name), strings.TrimSpace(description)
	if name == "" {
		return fmt.Errorf("role name is required")
	}
	var scoped []scopedPermission
	var global []string
	for _, value := range permissions {
		if strings.Contains(value, "@") {
			grant, err := s.parseScopedPermission(ctx, value)
			if err != nil {
				return err
			}
			scoped = append(scoped, grant)
		} else {
			global = append(global, value)
		}
	}
	permissions = uniquePermissions(global)
	if len(permissions) == 0 && len(scoped) == 0 {
		return fmt.Errorf("at least one permission is required")
	}
	// A role can hold no more than its creator holds.
	requested := append([]string{}, permissions...)
	for _, grant := range scoped {
		requested = append(requested, grant.String())
	}
	if err := s.requireCoversPermissions(ctx, requested); err != nil {
		return err
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO roles(id,name,description) VALUES($1,$2,$3)`), id, name, description); err != nil {
		return err
	}
	for _, permission := range permissions {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO role_permissions(role_id,permission) VALUES($1,$2)`), id, permission); err != nil {
			return err
		}
	}
	for _, grant := range scoped {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO role_permission_scopes(role_id,permission,resource_kind,resource_id) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`), id, grant.permission, grant.kind, grant.id); err != nil {
			return err
		}
		permissions = append(permissions, grant.String())
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "role.created", remote, map[string]any{"role_id": id, "name": name, "permissions": permissions})
}

func (s *Store) AssignRole(ctx context.Context, actorID, roleID, subjectType, subjectID, remote string) error {
	roleRights, err := s.RoleRights(ctx, roleID)
	if err != nil {
		return err
	}
	if err = s.requireCovers(ctx, roleRights); err != nil {
		return err
	}
	var statement string
	switch subjectType {
	case "user":
		statement = `INSERT INTO user_roles(user_id,role_id) VALUES($1,$2) ON CONFLICT DO NOTHING`
	case "group":
		statement = `INSERT INTO group_roles(group_id,role_id) VALUES($1,$2) ON CONFLICT DO NOTHING`
	case "service_account":
		statement = `INSERT INTO service_account_roles(service_account_id,role_id) VALUES($1,$2) ON CONFLICT DO NOTHING`
	default:
		return fmt.Errorf("invalid role subject")
	}
	_, err = s.db.ExecContext(ctx, s.query(statement), subjectID, roleID)
	if err == nil {
		_ = s.Audit(ctx, actorID, "role.assigned", remote, map[string]any{"role_id": roleID, "subject_type": subjectType, "subject_id": subjectID})
	}
	return err
}

func (s *Store) HasPermission(ctx context.Context, userID, permission string) (bool, error) {
	if !allowedPermissions[permission] {
		return false, nil
	}
	var allowed bool
	err := s.db.QueryRowContext(ctx, s.query(`WITH RECURSIVE effective_groups(id) AS (
        SELECT group_id FROM group_memberships WHERE user_id=$1
        UNION SELECT p.parent_group_id FROM group_parents p JOIN effective_groups g ON p.child_group_id=g.id
    ) SELECT EXISTS (
        SELECT 1 FROM users WHERE id=$1 AND is_admin=true
        UNION SELECT 1 FROM effective_groups eg JOIN admin_groups ag ON ag.group_id=eg.id
        UNION SELECT 1 FROM user_roles ur JOIN role_permissions rp ON rp.role_id=ur.role_id WHERE ur.user_id=$1 AND rp.permission=$2
        UNION SELECT 1 FROM group_roles gr JOIN role_permissions rp ON rp.role_id=gr.role_id JOIN effective_groups eg ON eg.id=gr.group_id WHERE rp.permission=$2
    )`), userID, permission).Scan(&allowed)
	return allowed, err
}

func (s *Store) ListServiceAccounts(ctx context.Context) ([]domain.ServiceAccount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,active,created_at,l.expires_at,l.last_used_at FROM service_accounts LEFT JOIN service_token_lifetime l ON l.account_id=id ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var accounts []domain.ServiceAccount
	for rows.Next() {
		var account domain.ServiceAccount
		if err = rows.Scan(&account.ID, &account.Name, &account.Active, &account.CreatedAt, &account.TokenExpiresAt, &account.LastUsedAt); err != nil {
			return nil, err
		}
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}

// requireRoleCovered refuses unless the actor holds everything the role confers, so removing a role is held to the
// same ceiling as granting it.
func (s *Store) requireRoleCovered(ctx context.Context, roleID string) error {
	rights, err := s.RoleRights(ctx, roleID)
	if err != nil {
		return err
	}
	return s.requireCovers(ctx, rights)
}

// requireServiceAccountCovered refuses unless the actor holds everything the service account can do.
func (s *Store) requireServiceAccountCovered(ctx context.Context, id string) error {
	rights, err := s.ServiceAccountRights(ctx, id)
	if err != nil {
		return err
	}
	return s.requireCovers(ctx, rights)
}

func (s *Store) CreateServiceAccount(ctx context.Context, actorID, name, roleID, remote string) (domain.ServiceAccount, string, error) {
	if roleID != "" {
		roleRights, err := s.RoleRights(ctx, roleID)
		if err != nil {
			return domain.ServiceAccount{}, "", err
		}
		if err = s.requireCovers(ctx, roleRights); err != nil {
			return domain.ServiceAccount{}, "", err
		}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return domain.ServiceAccount{}, "", fmt.Errorf("service account name is required")
	}
	id, err := randomUUID()
	if err != nil {
		return domain.ServiceAccount{}, "", err
	}
	token, err := randomToken(48)
	if err != nil {
		return domain.ServiceAccount{}, "", err
	}
	digest := sha256.Sum256([]byte(token))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.ServiceAccount{}, "", err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO service_accounts(id,name,token_hash) VALUES($1,$2,$3)`), id, name, digest[:]); err != nil {
		return domain.ServiceAccount{}, "", err
	}
	if roleID != "" {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO service_account_roles(service_account_id,role_id) VALUES($1,$2)`), id, roleID); err != nil {
			return domain.ServiceAccount{}, "", err
		}
	}
	expiry, err := s.issueServiceToken(ctx, tx, id)
	if err != nil {
		return domain.ServiceAccount{}, "", err
	}
	if err = tx.Commit(); err != nil {
		return domain.ServiceAccount{}, "", err
	}
	account := domain.ServiceAccount{TokenExpiresAt: &expiry, ID: id, Name: name, Active: true}
	_ = s.Audit(ctx, actorID, "service_account.created", remote, map[string]any{"service_account_id": id, "name": name})
	return account, token, nil
}

func (s *Store) ServiceAccountByToken(ctx context.Context, token string) (domain.ServiceAccount, []string, error) {
	digest := sha256.Sum256([]byte(token))
	var account domain.ServiceAccount
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,active,created_at,l.expires_at,l.last_used_at FROM service_accounts LEFT JOIN service_token_lifetime l ON l.account_id=id WHERE token_hash=$1 AND active=true AND l.expires_at>$2`), digest[:], time.Now().UTC()).
		Scan(&account.ID, &account.Name, &account.Active, &account.CreatedAt, &account.TokenExpiresAt, &account.LastUsedAt)
	if err != nil {
		return domain.ServiceAccount{}, nil, fmt.Errorf("invalid service token")
	}
	if account.LastUsedAt == nil || time.Since(*account.LastUsedAt) >= time.Hour {
		if _, err = s.db.ExecContext(ctx, s.query("UPDATE service_token_lifetime SET last_used_at=$1 WHERE account_id=$2"), time.Now().UTC(), account.ID); err != nil {
			return domain.ServiceAccount{}, nil, err
		}
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT DISTINCT p.permission FROM service_account_roles a JOIN role_permissions p ON p.role_id=a.role_id WHERE a.service_account_id=$1 ORDER BY p.permission`), account.ID)
	if err != nil {
		return domain.ServiceAccount{}, nil, err
	}
	defer rows.Close()
	var permissions []string
	for rows.Next() {
		var permission string
		if err = rows.Scan(&permission); err != nil {
			return domain.ServiceAccount{}, nil, err
		}
		permissions = append(permissions, permission)
	}
	return account, permissions, rows.Err()
}

func (s *Store) ListAuditEvents(ctx context.Context, limit int) ([]domain.AuditEvent, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT a.id,a.occurred_at,COALESCE(u.username,''),a.event_type,COALESCE(CAST(a.remote_address AS text),''),CAST(a.payload AS text) FROM audit_events a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT $1`), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []domain.AuditEvent
	for rows.Next() {
		var event domain.AuditEvent
		if err = rows.Scan(&event.ID, &event.OccurredAt, &event.ActorUsername, &event.EventType, &event.RemoteAddress, &event.Payload); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func uniquePermissions(values []string) []string {
	seen := map[string]bool{}
	var result []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if allowedPermissions[value] && !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

// scopedPermission grants a permission on a single resource instead of globally.
type scopedPermission struct{ permission, kind, id string }

func (g scopedPermission) String() string { return g.permission + "@" + g.kind + ":" + g.id }

// scopableKinds maps each resource kind to the permissions that may be scoped
// to it. group scopes cover the group and every nested child group.
var scopableKinds = map[string]map[string]bool{
	"application": {"applications.read": true, "applications.write": true},
	"group":       {"groups.read": true, "groups.write": true},
}

func (s *Store) parseScopedPermission(ctx context.Context, value string) (scopedPermission, error) {
	permission, resource, _ := strings.Cut(strings.TrimSpace(value), "@")
	kind, id, ok := strings.Cut(resource, ":")
	if !ok || id == "" || !scopableKinds[kind][permission] {
		return scopedPermission{}, fmt.Errorf("invalid scoped permission %q", value)
	}
	var found int
	table := map[string]string{"application": "oidc_clients", "group": "groups"}[kind]
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM `+table+` WHERE id=$1`), id).Scan(&found); err != nil {
		return scopedPermission{}, err
	}
	if found == 0 {
		return scopedPermission{}, fmt.Errorf("%s %q does not exist", kind, id)
	}
	return scopedPermission{permission, kind, id}, nil
}

// ScopeFor returns the resources of a kind on which the user holds permission,
// from global grants or role-scoped grants held directly or via groups.
func (s *Store) ScopeFor(ctx context.Context, userID, permission, kind string) (domain.Scope, error) {
	all, err := s.HasPermission(ctx, userID, permission)
	if err != nil || all {
		return domain.Scope{All: all}, err
	}
	scope := domain.Scope{IDs: map[string]bool{}}
	if !scopableKinds[kind][permission] {
		return scope, nil
	}
	rows, err := s.db.QueryContext(ctx, s.query(`WITH RECURSIVE effective_groups(id) AS (
        SELECT group_id FROM group_memberships WHERE user_id=$1
        UNION SELECT p.parent_group_id FROM group_parents p JOIN effective_groups g ON p.child_group_id=g.id
    ), granted(resource_id) AS (
        SELECT sc.resource_id FROM user_roles ur JOIN role_permission_scopes sc ON sc.role_id=ur.role_id WHERE ur.user_id=$1 AND sc.permission=$2 AND sc.resource_kind=$3
        UNION SELECT sc.resource_id FROM group_roles gr JOIN effective_groups eg ON eg.id=gr.group_id JOIN role_permission_scopes sc ON sc.role_id=gr.role_id WHERE sc.permission=$2 AND sc.resource_kind=$3
    ), expanded(resource_id) AS (
        SELECT resource_id FROM granted
        UNION SELECT p.child_group_id FROM group_parents p JOIN expanded e ON p.parent_group_id=e.resource_id WHERE CAST($3 AS text)='group'
    ) SELECT resource_id FROM expanded`), userID, permission, kind)
	if err != nil {
		return domain.Scope{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return domain.Scope{}, err
		}
		scope.IDs[id] = true
	}
	return scope, rows.Err()
}

// HasPermissionOn reports whether the user holds permission globally or scoped
// to the given resource.
func (s *Store) HasPermissionOn(ctx context.Context, userID, permission, kind, id string) (bool, error) {
	scope, err := s.ScopeFor(ctx, userID, permission, kind)
	return err == nil && scope.Allows(id), err
}

// DeleteServiceAccount removes a service account and with it its token and role assignments. A role made
// for the account alone (the "API key: ..." role the Create API key form builds) goes too, so no
// permissions are left behind that nobody holds.
func (s *Store) DeleteServiceAccount(ctx context.Context, actorID, id, remote string) error {
	if err := s.requireServiceAccountCovered(ctx, id); err != nil {
		return err
	}
	var name string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT name FROM service_accounts WHERE id=$1`), id).Scan(&name); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("service account not found")
		}
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, s.query(`SELECT r.id FROM service_account_roles a JOIN roles r ON r.id=a.role_id
        WHERE a.service_account_id=$1 AND r.name LIKE 'API key: %'
        AND NOT EXISTS (SELECT 1 FROM service_account_roles o WHERE o.role_id=r.id AND o.service_account_id<>$1)
        AND NOT EXISTS (SELECT 1 FROM user_roles u WHERE u.role_id=r.id)
        AND NOT EXISTS (SELECT 1 FROM group_roles g WHERE g.role_id=r.id)`), id)
	if err != nil {
		return err
	}
	var dedicated []string
	for rows.Next() {
		var roleID string
		if err = rows.Scan(&roleID); err != nil {
			rows.Close()
			return err
		}
		dedicated = append(dedicated, roleID)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM service_accounts WHERE id=$1`), id); err != nil {
		return err
	}
	for _, roleID := range dedicated {
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM roles WHERE id=$1`), roleID); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "service_account.deleted", remote, map[string]any{"service_account_id": id, "name": name, "roles_removed": len(dedicated)})
}
