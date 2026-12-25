package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"nativesso/internal/domain"
)

// Sentinel errors let the SCIM layer pick the right status code.
var (
	ErrSCIMNotFound  = errors.New("resource not found")
	ErrSCIMConflict  = errors.New("resource already exists")
	ErrSCIMInvalid   = errors.New("invalid value")
	ErrSCIMProtected = errors.New("administrator accounts cannot be changed over SCIM")
)

const scimUserColumns = `u.id,COALESCE(p.external_id,''),u.username,u.display_name,u.email,u.active,u.created_at,u.updated_at`
const scimUserFrom = ` FROM users u LEFT JOIN scim_provisioned p ON p.kind='user' AND p.resource_id=u.id`

func scanSCIMUser(row interface{ Scan(...any) error }) (domain.SCIMUser, error) {
	var u domain.SCIMUser
	err := row.Scan(&u.ID, &u.ExternalID, &u.UserName, &u.DisplayName, &u.Email, &u.Active, &u.Created, &u.Modified)
	return u, err
}

func (s *Store) scimUserGroups(ctx context.Context, userID string) ([]domain.Ref, error) {
	return s.refs(ctx, `SELECT g.id,g.name FROM group_memberships m JOIN groups g ON g.id=m.group_id WHERE m.user_id=$1 ORDER BY lower(g.name)`, userID)
}

// SCIMGetUser returns one user.
func (s *Store) SCIMGetUser(ctx context.Context, id string) (domain.SCIMUser, error) {
	u, err := scanSCIMUser(s.db.QueryRowContext(ctx, s.query(`SELECT `+scimUserColumns+scimUserFrom+` WHERE u.id=$1`), id))
	if err == sql.ErrNoRows {
		return u, ErrSCIMNotFound
	}
	if err != nil {
		return u, err
	}
	u.Groups, err = s.scimUserGroups(ctx, id)
	return u, err
}

// SCIMListUsers lists users, optionally filtered by one attribute equality.
// field is "", "userName", "externalId", "id" or "emails.value".
func (s *Store) SCIMListUsers(ctx context.Context, field, value string, start, count int) ([]domain.SCIMUser, int, error) {
	where, args := "", []any{}
	switch field {
	case "":
	case "userName":
		where, args = ` WHERE lower(u.username)=lower($1)`, []any{value}
	case "externalId":
		where, args = ` WHERE p.external_id=$1`, []any{value}
	case "id":
		where, args = ` WHERE u.id=$1`, []any{value}
	case "emails.value":
		where, args = ` WHERE lower(u.email)=lower($1)`, []any{value}
	default:
		return nil, 0, ErrSCIMInvalid
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*)`+scimUserFrom+where), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	n := len(args)
	rows, err := s.db.QueryContext(ctx, s.query(fmt.Sprintf(`SELECT `+scimUserColumns+scimUserFrom+where+` ORDER BY lower(u.username) LIMIT $%d OFFSET $%d`, n+1, n+2)), append(args, count, start-1)...)
	if err != nil {
		return nil, 0, err
	}
	var users []domain.SCIMUser
	for rows.Next() {
		u, scanErr := scanSCIMUser(rows)
		if scanErr != nil {
			rows.Close()
			return nil, 0, scanErr
		}
		users = append(users, u)
	}
	rows.Close()
	for i := range users {
		if users[i].Groups, err = s.scimUserGroups(ctx, users[i].ID); err != nil {
			return nil, 0, err
		}
	}
	return users, total, nil
}

func validSCIMUserName(name string) bool {
	normalized, err := NormalizeUsername(name)
	return err == nil && normalized == name && len(name) <= 200 && !strings.ContainsAny(name, " \t\r\n")
}

// SCIMCreateUser provisions a user that cannot sign in with a local password.
func (s *Store) SCIMCreateUser(ctx context.Context, service string, ch domain.SCIMUserChange) (domain.SCIMUser, error) {
	if ch.UserName == nil || !validSCIMUserName(*ch.UserName) {
		return domain.SCIMUser{}, fmt.Errorf("%w: userName is required", ErrSCIMInvalid)
	}
	username := *ch.UserName
	display, email, external, active := username, "", "", true
	if ch.DisplayName != nil && strings.TrimSpace(*ch.DisplayName) != "" {
		display = strings.TrimSpace(*ch.DisplayName)
	}
	if ch.Email != nil {
		email = strings.TrimSpace(*ch.Email)
	}
	if ch.ExternalID != nil {
		external = *ch.ExternalID
	}
	if ch.Active != nil {
		active = *ch.Active
	}
	id, err := randomUUID()
	if err != nil {
		return domain.SCIMUser{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.SCIMUser{}, err
	}
	defer tx.Rollback()
	var exists int
	if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(username)=lower($1)`), username).Scan(&exists); err != nil {
		return domain.SCIMUser{}, err
	}
	if exists > 0 {
		return domain.SCIMUser{}, fmt.Errorf("%w: userName %q is taken", ErrSCIMConflict, username)
	}
	if taken, takenErr := emailTakenByOther(ctx, tx, s, email, id); takenErr != nil {
		return domain.SCIMUser{}, takenErr
	} else if taken {
		return domain.SCIMUser{}, fmt.Errorf("%w: email %q is already used by another account", ErrSCIMConflict, email)
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash,active) VALUES($1,$2,$3,$4,$5,$6)`), id, username, email, display, unusablePasswordHash, active); err != nil {
		return domain.SCIMUser{}, err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO scim_provisioned(kind,resource_id,external_id) VALUES('user',$1,$2)`), id, external); err != nil {
		return domain.SCIMUser{}, err
	}
	if err = tx.Commit(); err != nil {
		return domain.SCIMUser{}, err
	}
	_ = s.Audit(ctx, "", "scim.user_created", "", map[string]any{"user_id": id, "service_account": service})
	return s.SCIMGetUser(ctx, id)
}

// SCIMUpdateUser applies a change. Administrators are off limits, and
// deactivating a user ends their sessions and tokens.
func (s *Store) SCIMUpdateUser(ctx context.Context, service, id string, ch domain.SCIMUserChange) (domain.SCIMUser, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE id=$1`), id).Scan(&exists); err != nil {
		return domain.SCIMUser{}, err
	}
	if exists == 0 {
		return domain.SCIMUser{}, ErrSCIMNotFound
	}
	// administrators, including those who are administrators through a group, are off limits
	if isAdmin, err := s.IsEffectiveAdmin(ctx, id); err != nil {
		return domain.SCIMUser{}, err
	} else if isAdmin {
		return domain.SCIMUser{}, ErrSCIMProtected
	}
	// SCIM manages only the users it provisioned. A local or directory-linked user renamed or re-emailed through SCIM
	// would be a way to take over that account (a directory user's sign-in binds as the entry named by the username).
	var provisioned int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM scim_provisioned WHERE kind='user' AND resource_id=$1`), id).Scan(&provisioned); err != nil {
		return domain.SCIMUser{}, err
	}
	if provisioned == 0 {
		return domain.SCIMUser{}, ErrSCIMProtected
	}
	if err := s.requireAffectsUser(ctx, id); err != nil {
		return domain.SCIMUser{}, ErrSCIMProtected
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.SCIMUser{}, err
	}
	defer tx.Rollback()
	set := func(column string, value any) error {
		_, err := tx.ExecContext(ctx, s.query(`UPDATE users SET `+column+`=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2`), value, id)
		return err
	}
	if ch.UserName != nil {
		if !validSCIMUserName(*ch.UserName) {
			return domain.SCIMUser{}, fmt.Errorf("%w: invalid userName", ErrSCIMInvalid)
		}
		var clash int
		if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(username)=lower($1) AND id<>$2`), *ch.UserName, id).Scan(&clash); err != nil {
			return domain.SCIMUser{}, err
		}
		if clash > 0 {
			return domain.SCIMUser{}, fmt.Errorf("%w: userName %q is taken", ErrSCIMConflict, *ch.UserName)
		}
		if err = set("username", *ch.UserName); err != nil {
			return domain.SCIMUser{}, err
		}
	}
	if ch.DisplayName != nil {
		if err = set("display_name", strings.TrimSpace(*ch.DisplayName)); err != nil {
			return domain.SCIMUser{}, err
		}
	}
	if ch.Email != nil {
		if taken, takenErr := emailTakenByOther(ctx, tx, s, *ch.Email, id); takenErr != nil {
			return domain.SCIMUser{}, takenErr
		} else if taken {
			return domain.SCIMUser{}, fmt.Errorf("%w: email %q is already used by another account", ErrSCIMConflict, *ch.Email)
		}
		if err = set("email", strings.TrimSpace(*ch.Email)); err != nil {
			return domain.SCIMUser{}, err
		}
	}
	if ch.Active != nil {
		if err = set("active", *ch.Active); err != nil {
			return domain.SCIMUser{}, err
		}
		if !*ch.Active {
			if err = s.revokeUserCredentials(ctx, tx, id); err != nil {
				return domain.SCIMUser{}, err
			}
		}
	}
	if ch.ExternalID != nil {
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM scim_provisioned WHERE kind='user' AND resource_id=$1`), id); err != nil {
			return domain.SCIMUser{}, err
		}
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO scim_provisioned(kind,resource_id,external_id) VALUES('user',$1,$2)`), id, *ch.ExternalID); err != nil {
			return domain.SCIMUser{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return domain.SCIMUser{}, err
	}
	_ = s.Audit(ctx, "", "scim.user_updated", "", map[string]any{"user_id": id, "service_account": service})
	return s.SCIMGetUser(ctx, id)
}

// SCIMDeleteUser deactivates the user instead of removing the row, so audit
// history and memberships stay intact. The user then reads back with active=false.
func (s *Store) SCIMDeleteUser(ctx context.Context, service, id string) error {
	off := false
	_, err := s.SCIMUpdateUser(ctx, service, id, domain.SCIMUserChange{Active: &off})
	return err
}

// ---- groups ----

func (s *Store) scimGroupMembers(ctx context.Context, groupID string) ([]domain.Ref, error) {
	return s.refs(ctx, `SELECT u.id,u.username FROM group_memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=$1 ORDER BY lower(u.username)`, groupID)
}

func (s *Store) SCIMGetGroup(ctx context.Context, id string) (domain.SCIMGroup, error) {
	var g domain.SCIMGroup
	err := s.db.QueryRowContext(ctx, s.query(`SELECT g.id,COALESCE(p.external_id,''),g.name,g.created_at FROM groups g LEFT JOIN scim_provisioned p ON p.kind='group' AND p.resource_id=g.id WHERE g.id=$1`), id).Scan(&g.ID, &g.ExternalID, &g.DisplayName, &g.Created)
	if err == sql.ErrNoRows {
		return g, ErrSCIMNotFound
	}
	if err != nil {
		return g, err
	}
	g.Members, err = s.scimGroupMembers(ctx, id)
	return g, err
}

// SCIMListGroups lists groups, optionally filtered by displayName, externalId or id.
func (s *Store) SCIMListGroups(ctx context.Context, field, value string, start, count int) ([]domain.SCIMGroup, int, error) {
	where, args := "", []any{}
	switch field {
	case "":
	case "displayName":
		where, args = ` WHERE lower(g.name)=lower($1)`, []any{value}
	case "externalId":
		where, args = ` WHERE p.external_id=$1`, []any{value}
	case "id":
		where, args = ` WHERE g.id=$1`, []any{value}
	default:
		return nil, 0, ErrSCIMInvalid
	}
	from := ` FROM groups g LEFT JOIN scim_provisioned p ON p.kind='group' AND p.resource_id=g.id`
	var total int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*)`+from+where), args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	n := len(args)
	rows, err := s.db.QueryContext(ctx, s.query(fmt.Sprintf(`SELECT g.id,COALESCE(p.external_id,''),g.name,g.created_at`+from+where+` ORDER BY lower(g.name) LIMIT $%d OFFSET $%d`, n+1, n+2)), append(args, count, start-1)...)
	if err != nil {
		return nil, 0, err
	}
	var groups []domain.SCIMGroup
	for rows.Next() {
		var g domain.SCIMGroup
		if err = rows.Scan(&g.ID, &g.ExternalID, &g.DisplayName, &g.Created); err != nil {
			rows.Close()
			return nil, 0, err
		}
		groups = append(groups, g)
	}
	rows.Close()
	for i := range groups {
		if groups[i].Members, err = s.scimGroupMembers(ctx, groups[i].ID); err != nil {
			return nil, 0, err
		}
	}
	return groups, total, nil
}

func (s *Store) scimApplyMembers(ctx context.Context, tx *sql.Tx, groupID string, ch domain.SCIMGroupChange) error {
	check := func(userID string) error {
		var n int
		if err := tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE id=$1`), userID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w: member %q does not exist", ErrSCIMInvalid, userID)
		}
		return nil
	}
	if ch.Members != nil {
		if _, err := tx.ExecContext(ctx, s.query(`DELETE FROM group_memberships WHERE group_id=$1`), groupID); err != nil {
			return err
		}
		for _, id := range *ch.Members {
			if err := check(id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO group_memberships(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING`), id, groupID); err != nil {
				return err
			}
		}
	}
	for _, id := range ch.Add {
		if err := check(id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO group_memberships(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING`), id, groupID); err != nil {
			return err
		}
	}
	for _, id := range ch.Remove {
		if _, err := tx.ExecContext(ctx, s.query(`DELETE FROM group_memberships WHERE user_id=$1 AND group_id=$2`), id, groupID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SCIMCreateGroup(ctx context.Context, service string, ch domain.SCIMGroupChange) (domain.SCIMGroup, error) {
	if ch.DisplayName == nil || strings.TrimSpace(*ch.DisplayName) == "" || len(*ch.DisplayName) > 200 {
		return domain.SCIMGroup{}, fmt.Errorf("%w: displayName is required", ErrSCIMInvalid)
	}
	name := strings.TrimSpace(*ch.DisplayName)
	id, err := randomUUID()
	if err != nil {
		return domain.SCIMGroup{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.SCIMGroup{}, err
	}
	defer tx.Rollback()
	var exists int
	if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE lower(name)=lower($1)`), name).Scan(&exists); err != nil {
		return domain.SCIMGroup{}, err
	}
	if exists > 0 {
		return domain.SCIMGroup{}, fmt.Errorf("%w: group %q exists", ErrSCIMConflict, name)
	}
	external := ""
	if ch.ExternalID != nil {
		external = *ch.ExternalID
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO groups(id,name) VALUES($1,$2)`), id, name); err != nil {
		return domain.SCIMGroup{}, err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO group_profiles(group_id,description) VALUES($1,$2)`), id, "Provisioned over SCIM"); err != nil {
		return domain.SCIMGroup{}, err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO scim_provisioned(kind,resource_id,external_id) VALUES('group',$1,$2)`), id, external); err != nil {
		return domain.SCIMGroup{}, err
	}
	if err = s.scimApplyMembers(ctx, tx, id, ch); err != nil {
		return domain.SCIMGroup{}, err
	}
	if err = tx.Commit(); err != nil {
		return domain.SCIMGroup{}, err
	}
	_ = s.Audit(ctx, "", "scim.group_created", "", map[string]any{"group_id": id, "service_account": service})
	return s.SCIMGetGroup(ctx, id)
}

// scimGuardGroup limits SCIM group writes to groups SCIM provisioned itself, and to those whose rights the SCIM
// service account holds (the same ceiling the web and API paths apply).
func (s *Store) scimGuardGroup(ctx context.Context, id string) error {
	var exists int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE id=$1`), id).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrSCIMNotFound
	}
	var provisioned int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM scim_provisioned WHERE kind='group' AND resource_id=$1`), id).Scan(&provisioned); err != nil {
		return err
	}
	if provisioned == 0 {
		return ErrSCIMProtected
	}
	if err := s.requireGroupChange(ctx, id); err != nil {
		return ErrSCIMProtected
	}
	return nil
}

func (s *Store) SCIMUpdateGroup(ctx context.Context, service, id string, ch domain.SCIMGroupChange) (domain.SCIMGroup, error) {
	if err := s.scimGuardGroup(ctx, id); err != nil {
		return domain.SCIMGroup{}, err
	}
	if grants, gerr := s.GroupGrantsAdmin(ctx, id); gerr != nil {
		return domain.SCIMGroup{}, gerr
	} else if grants && (ch.Members != nil || len(ch.Add) > 0 || len(ch.Remove) > 0) {
		return domain.SCIMGroup{}, ErrSCIMProtected
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.SCIMGroup{}, err
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE id=$1`), id).Scan(&n); err != nil {
		return domain.SCIMGroup{}, err
	}
	if n == 0 {
		return domain.SCIMGroup{}, ErrSCIMNotFound
	}
	if ch.DisplayName != nil {
		name := strings.TrimSpace(*ch.DisplayName)
		if name == "" || len(name) > 200 {
			return domain.SCIMGroup{}, fmt.Errorf("%w: displayName", ErrSCIMInvalid)
		}
		if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE lower(name)=lower($1) AND id<>$2`), name, id).Scan(&n); err != nil {
			return domain.SCIMGroup{}, err
		}
		if n > 0 {
			return domain.SCIMGroup{}, fmt.Errorf("%w: group %q exists", ErrSCIMConflict, name)
		}
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE groups SET name=$1 WHERE id=$2`), name, id); err != nil {
			return domain.SCIMGroup{}, err
		}
	}
	if ch.ExternalID != nil {
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM scim_provisioned WHERE kind='group' AND resource_id=$1`), id); err != nil {
			return domain.SCIMGroup{}, err
		}
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO scim_provisioned(kind,resource_id,external_id) VALUES('group',$1,$2)`), id, *ch.ExternalID); err != nil {
			return domain.SCIMGroup{}, err
		}
	}
	if err = s.scimApplyMembers(ctx, tx, id, ch); err != nil {
		return domain.SCIMGroup{}, err
	}
	if err = tx.Commit(); err != nil {
		return domain.SCIMGroup{}, err
	}
	_ = s.Audit(ctx, "", "scim.group_updated", "", map[string]any{"group_id": id, "service_account": service})
	return s.SCIMGetGroup(ctx, id)
}

func (s *Store) SCIMDeleteGroup(ctx context.Context, service, id string) error {
	if err := s.scimGuardGroup(ctx, id); err != nil {
		return err
	}
	if grants, gerr := s.GroupGrantsAdmin(ctx, id); gerr != nil {
		return gerr
	} else if grants {
		return ErrSCIMProtected
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM role_permission_scopes WHERE resource_kind='group' AND resource_id=$1`), id); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM groups WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrSCIMNotFound
	}
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM scim_provisioned WHERE kind='group' AND resource_id=$1`), id); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_ = s.Audit(ctx, "", "scim.group_deleted", "", map[string]any{"group_id": id, "service_account": service})
	return nil
}
