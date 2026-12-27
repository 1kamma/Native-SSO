package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// The privilege rule, in one place: nobody may grant, assign or change more than
// they hold themselves.
//
// The acting principal travels in the request context (WithActor). The web
// session middleware and the API set it; the command line, startup jobs and
// scheduled synchronization run without one and are trusted, as they always
// were. Every store operation that can raise someone's rights calls one of the
// require* functions below, so the web interface, the API and SCIM share one
// ceiling instead of each handler remembering its own check.

// ErrPrivilege is returned when an actor would grant or affect more than they hold.
var ErrPrivilege = errors.New("you cannot grant or change rights you do not hold yourself")

// Actor is the authenticated principal behind a request.
type Actor struct {
	UserID string
	// ServiceAccountPermissions is set for a service account: it holds exactly
	// these permissions and is never an administrator.
	ServiceAccountPermissions []string
	ServiceAccount            bool
}

type actorKey struct{}

// WithActor records who is acting, for the privilege checks.
func WithActor(ctx context.Context, actor Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// ActorFrom returns the acting principal, if the request has one.
func ActorFrom(ctx context.Context) (Actor, bool) {
	actor, ok := ctx.Value(actorKey{}).(Actor)
	return actor, ok
}

// Rights is the set of permissions a principal holds.
type Rights struct {
	Admin  bool
	Global map[string]bool
	Scoped map[string]bool // "permission@kind:id"
}

// Covers reports whether the principal holds permission: a global permission,
// or a scoped one (which a global grant of the same permission also covers).
func (r Rights) Covers(permission string) bool {
	if r.Admin {
		return true
	}
	if name, _, scoped := strings.Cut(permission, "@"); scoped {
		return r.Global[name] || r.Scoped[permission]
	}
	return r.Global[permission]
}

// CoversAll reports whether r holds everything in other; admin other is covered only by an admin.
func (r Rights) CoversAll(other Rights) bool {
	if other.Admin && !r.Admin {
		return false
	}
	for p := range other.Global {
		if !r.Covers(p) {
			return false
		}
	}
	for p := range other.Scoped {
		if !r.Covers(p) {
			return false
		}
	}
	return true
}

func newRights() Rights { return Rights{Global: map[string]bool{}, Scoped: map[string]bool{}} }

// UserRights computes what a user holds: the administrator flag or group, plus
// every permission of their roles and of the roles of every group they are in.
func (s *Store) UserRights(ctx context.Context, userID string) (Rights, error) {
	rights := newRights()
	admin, err := s.IsEffectiveAdmin(ctx, userID)
	if err != nil {
		return rights, err
	}
	rights.Admin = admin
	rows, err := s.db.QueryContext(ctx, s.query(effectiveGroupsCTE+`
		SELECT rp.permission, '' FROM user_roles ur JOIN role_permissions rp ON rp.role_id=ur.role_id WHERE ur.user_id=$1
		UNION SELECT rp.permission, '' FROM group_roles gr JOIN role_permissions rp ON rp.role_id=gr.role_id JOIN effective_groups eg ON eg.id=gr.group_id
		UNION SELECT sc.permission||'@'||sc.resource_kind||':'||sc.resource_id, 's' FROM user_roles ur JOIN role_permission_scopes sc ON sc.role_id=ur.role_id WHERE ur.user_id=$1
		UNION SELECT sc.permission||'@'||sc.resource_kind||':'||sc.resource_id, 's' FROM group_roles gr JOIN role_permission_scopes sc ON sc.role_id=gr.role_id JOIN effective_groups eg ON eg.id=gr.group_id`), userID)
	if err != nil {
		return rights, err
	}
	defer rows.Close()
	return scanRights(rows, rights)
}

type rowScanner interface {
	Next() bool
	Scan(...any) error
	Err() error
}

func scanRights(rows rowScanner, rights Rights) (Rights, error) {
	for rows.Next() {
		var permission, kind string
		if err := rows.Scan(&permission, &kind); err != nil {
			return rights, err
		}
		if kind == "s" {
			rights.Scoped[permission] = true
		} else {
			rights.Global[permission] = true
		}
	}
	return rights, rows.Err()
}

// RoleRights is what holding the role confers.
func (s *Store) RoleRights(ctx context.Context, roleID string) (Rights, error) {
	rights := newRights()
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT permission,'' FROM role_permissions WHERE role_id=$1 UNION SELECT permission||'@'||resource_kind||':'||resource_id,'s' FROM role_permission_scopes WHERE role_id=$1`), roleID)
	if err != nil {
		return rights, err
	}
	defer rows.Close()
	return scanRights(rows, rights)
}

// ServiceAccountRights is what the service account's roles confer.
func (s *Store) ServiceAccountRights(ctx context.Context, accountID string) (Rights, error) {
	rights := newRights()
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT rp.permission,'' FROM service_account_roles a JOIN role_permissions rp ON rp.role_id=a.role_id WHERE a.service_account_id=$1
		UNION SELECT sc.permission||'@'||sc.resource_kind||':'||sc.resource_id,'s' FROM service_account_roles a JOIN role_permission_scopes sc ON sc.role_id=a.role_id WHERE a.service_account_id=$1`), accountID)
	if err != nil {
		return rights, err
	}
	defer rows.Close()
	return scanRights(rows, rights)
}

// GroupRights is what membership of the group confers: the roles of the group
// and of every group that contains it, and administrator rights if any of them is
// designated.
func (s *Store) GroupRights(ctx context.Context, groupID string) (Rights, error) {
	rights := newRights()
	grantsAdmin, err := s.GroupGrantsAdmin(ctx, groupID)
	if err != nil {
		return rights, err
	}
	rights.Admin = grantsAdmin
	const up = `WITH RECURSIVE up(id) AS (SELECT $1 UNION SELECT p.parent_group_id FROM group_parents p JOIN up ON p.child_group_id=up.id) `
	rows, err := s.db.QueryContext(ctx, s.query(up+`SELECT rp.permission,'' FROM group_roles gr JOIN up ON up.id=gr.group_id JOIN role_permissions rp ON rp.role_id=gr.role_id
		UNION SELECT sc.permission||'@'||sc.resource_kind||':'||sc.resource_id,'s' FROM group_roles gr JOIN up ON up.id=gr.group_id JOIN role_permission_scopes sc ON sc.role_id=gr.role_id`), groupID)
	if err != nil {
		return rights, err
	}
	defer rows.Close()
	return scanRights(rows, rights)
}

// actorRights returns the rights of the acting principal. trusted is true when the
// request has no actor (command line, startup, scheduled jobs): no ceiling applies.
func (s *Store) actorRights(ctx context.Context) (rights Rights, actor Actor, trusted bool, err error) {
	actor, ok := ActorFrom(ctx)
	if !ok {
		return Rights{}, Actor{}, true, nil
	}
	if actor.ServiceAccount {
		rights = newRights()
		for _, p := range actor.ServiceAccountPermissions {
			if strings.Contains(p, "@") {
				rights.Scoped[p] = true
			} else {
				rights.Global[p] = true
			}
		}
		return rights, actor, false, nil
	}
	rights, err = s.UserRights(ctx, actor.UserID)
	return rights, actor, false, err
}

// requireCovers refuses unless the actor holds everything in want.
func (s *Store) requireCovers(ctx context.Context, want Rights) error {
	have, _, trusted, err := s.actorRights(ctx)
	if err != nil || trusted {
		return err
	}
	if !have.CoversAll(want) {
		return ErrPrivilege
	}
	return nil
}

// requireCoversPermissions is requireCovers for a list of permission names.
func (s *Store) requireCoversPermissions(ctx context.Context, permissions []string) error {
	want := newRights()
	for _, p := range permissions {
		if strings.Contains(p, "@") {
			want.Scoped[p] = true
		} else {
			want.Global[p] = true
		}
	}
	return s.requireCovers(ctx, want)
}

// requireAffectsUser refuses a change to another user's credentials, profile or
// status unless the actor holds at least everything that user holds, and
// administrators are touched only by administrators. A user may always change
// themselves. Otherwise users.write would be a path to taking over any account
// that holds more rights than the actor.
func (s *Store) requireAffectsUser(ctx context.Context, targetID string) error {
	have, actor, trusted, err := s.actorRights(ctx)
	if err != nil || trusted {
		return err
	}
	if !actor.ServiceAccount && actor.UserID == targetID {
		return nil
	}
	want, err := s.UserRights(ctx, targetID)
	if err != nil {
		return err
	}
	if !have.CoversAll(want) {
		return fmt.Errorf("%w: that account holds rights you do not", ErrPrivilege)
	}
	return nil
}

// sourceLinksAdministrator reports whether any account linked through table (external_ldap_users or
// external_radius_users) to the source is an administrator.
func (s *Store) sourceLinksAdministrator(ctx context.Context, table, sourceID string) (bool, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT user_id FROM `+table+` WHERE source_id=$1`), sourceID)
	if err != nil {
		return false, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return false, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		if admin, aerr := s.IsEffectiveAdmin(ctx, id); aerr != nil || admin {
			return admin, aerr
		}
	}
	return false, nil
}

// requireCoversSourceUsers refuses unless the actor holds at least the rights of every account linked through table
// (external_ldap_users or external_radius_users) to the source. Administrators are covered only by administrators.
func (s *Store) requireCoversSourceUsers(ctx context.Context, table, sourceID string) error {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT user_id FROM `+table+` WHERE source_id=$1`), sourceID)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		if err = s.requireAffectsUser(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// syncDelegateInitiated reports whether a delegated (non-administrator) user, as opposed to an administrator or a
// scheduled run, started the running synchronization.
func (s *Store) syncDelegateInitiated(ctx context.Context) (bool, error) {
	rights, _, trusted, err := s.actorRights(ctx)
	if err != nil || trusted {
		return false, err
	}
	return !rights.Admin, nil
}

// syncAdminInitiated reports whether an administrator started the running synchronization. A scheduled run (no
// actor) and one started by a delegated user are not: they must not change who holds administrator rights.
func (s *Store) syncAdminInitiated(ctx context.Context) (bool, error) {
	rights, _, trusted, err := s.actorRights(ctx)
	if err != nil || trusted {
		return false, err
	}
	return rights.Admin, nil
}

// actorUserID is the user behind the request, or "" for the command line, scheduled jobs and service accounts.
func actorUserID(ctx context.Context) string {
	if actor, ok := ActorFrom(ctx); ok && !actor.ServiceAccount {
		return actor.UserID
	}
	return ""
}

// requireDirectoryDataRight guards claim and attribute mappings that release organisation data (administrator
// status, group names, directory attributes and DNs) into an application's tokens. Someone who may edit one
// application (applications.write on it) could otherwise read that data for anybody who signs in, without holding
// users.read. Mapping the user's own id, name, email or a constant needs nothing more.
func (s *Store) requireDirectoryDataRight(ctx context.Context, source string) error {
	switch source {
	case "is_admin", "groups", "ldap_attribute", "ldap_attribute_all", "ldap_dn":
		if err := s.requireCoversPermissions(ctx, []string{"users.read"}); err != nil {
			return fmt.Errorf("mapping %q releases directory data: it needs the users.read permission", source)
		}
	}
	return nil
}

// requireAdminActor refuses unless the actor is an administrator.
func (s *Store) requireAdminActor(ctx context.Context) error {
	have, _, trusted, err := s.actorRights(ctx)
	if err != nil || trusted {
		return err
	}
	if !have.Admin {
		return fmt.Errorf("only administrators can do that")
	}
	return nil
}

// requireGroupChange refuses adding a member to, or nesting a group under,
// a group that confers rights the actor lacks (administrator rights included).
func (s *Store) requireGroupChange(ctx context.Context, groupID string) error {
	want, err := s.GroupRights(ctx, groupID)
	if err != nil {
		return err
	}
	return s.requireCovers(ctx, want)
}

// groupCarriesRole reports whether the group, or a group that contains it, is granted any role.
func groupCarriesRole(ctx context.Context, s *Store, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, groupID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, s.query(`WITH RECURSIVE up(id) AS (SELECT $1 UNION SELECT p.parent_group_id FROM group_parents p JOIN up ON p.child_group_id=up.id) SELECT COUNT(*) FROM up JOIN group_roles gr ON gr.group_id=up.id`), groupID).Scan(&n)
	return n > 0, err
}

type syncQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// groupRightsDigest summarises what membership of a group confers: the roles of the group and of every group that
// contains it, their permissions, and administrator designation. It is empty for a group that confers nothing. It
// takes the transaction of the sync, because a SQLite database has a single connection.
func (s *Store) groupRightsDigest(ctx context.Context, q syncQuerier, groupID string) (string, error) {
	const up = `WITH RECURSIVE up(id) AS (SELECT $1 UNION SELECT p.parent_group_id FROM group_parents p JOIN up ON p.child_group_id=up.id) `
	var parts []string
	for _, query := range []string{
		up + `SELECT 'role:'||gr.role_id FROM group_roles gr JOIN up ON up.id=gr.group_id`,
		up + `SELECT 'perm:'||gr.role_id||':'||rp.permission FROM group_roles gr JOIN up ON up.id=gr.group_id JOIN role_permissions rp ON rp.role_id=gr.role_id`,
		up + `SELECT 'scope:'||gr.role_id||':'||sc.permission||'@'||sc.resource_kind||':'||sc.resource_id FROM group_roles gr JOIN up ON up.id=gr.group_id JOIN role_permission_scopes sc ON sc.role_id=gr.role_id`,
		up + `SELECT 'admin:'||a.group_id FROM admin_groups a JOIN up ON up.id=a.group_id`,
	} {
		rows, err := q.QueryContext(ctx, s.query(query), groupID)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var part string
			if err = rows.Scan(&part); err != nil {
				rows.Close()
				return "", err
			}
			parts = append(parts, part)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return "", err
		}
	}
	if len(parts) == 0 {
		return "", nil
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:]), nil
}

// syncGroupApproved reports whether an unattended (scheduled) sync may change the membership of a group. A group
// that confers nothing needs no approval. One that carries roles or administrator rights needs an administrator to
// have run the synchronization with the group's rights as they are now: the approval is recorded by such a run and
// ends when a role is added to the group or a role's permissions change (LD-9).
func (s *Store) syncGroupApproved(ctx context.Context, q syncQuerier, sourceID, groupID string) (bool, error) {
	digest, err := s.groupRightsDigest(ctx, q, groupID)
	if err != nil || digest == "" {
		return true, err
	}
	var approved string
	err = q.QueryRowContext(ctx, s.query(`SELECT rights_digest FROM sync_group_approvals WHERE source_id=$1 AND group_id=$2`), sourceID, groupID).Scan(&approved)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil && approved == digest, err
}

// approveSyncedGroup records that an administrator's synchronization applied the group with its current rights.
func (s *Store) approveSyncedGroup(ctx context.Context, q syncQuerier, sourceID, groupID, actorID string) error {
	digest, err := s.groupRightsDigest(ctx, q, groupID)
	if err != nil {
		return err
	}
	if digest == "" {
		_, err = q.ExecContext(ctx, s.query(`DELETE FROM sync_group_approvals WHERE source_id=$1 AND group_id=$2`), sourceID, groupID)
		return err
	}
	_, err = q.ExecContext(ctx, s.query(`INSERT INTO sync_group_approvals(source_id,group_id,rights_digest,approved_by,approved_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(source_id,group_id) DO UPDATE SET rights_digest=excluded.rights_digest,approved_by=excluded.approved_by,approved_at=excluded.approved_at`), sourceID, groupID, digest, actorID, time.Now().UTC())
	return err
}
