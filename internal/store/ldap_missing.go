package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"nativesso/internal/domain"
)

// defaultLDAPGuardPercent is the share of a source's users that may vanish in one synchronization before
// disabling them is held back for review.
const defaultLDAPGuardPercent = 50

// minimumUsersForGuard is the fewest linked users for which the percentage check applies; with fewer,
// one deleted account would always look like a mass deletion.
const minimumUsersForGuard = 3

type ldapUserState struct {
	DisabledBySync, Dismissed bool
	MissingSince              *time.Time
	Reason                    string
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func defaultLDAPSyncOptions() domain.LDAPSyncOptions {
	return domain.LDAPSyncOptions{DeactivateMissing: true, GuardPercent: defaultLDAPGuardPercent}
}

func (s *Store) ldapSyncOptions(ctx context.Context, q queryRower, sourceID string) (domain.LDAPSyncOptions, error) {
	options := defaultLDAPSyncOptions()
	var guardAt sql.NullTime
	err := q.QueryRowContext(ctx, s.query(`SELECT deactivate_missing,guard_percent,guard_note,guard_at FROM ldap_source_sync_options WHERE source_id=$1`), sourceID).Scan(&options.DeactivateMissing, &options.GuardPercent, &options.GuardNote, &guardAt)
	if err == sql.ErrNoRows {
		return options, nil
	}
	if err != nil {
		return options, err
	}
	if guardAt.Valid {
		v := guardAt.Time
		options.GuardAt = &v
	}
	return options, nil
}

// LDAPSyncOptions returns what a synchronization of the source does with users that disappeared.
func (s *Store) LDAPSyncOptions(ctx context.Context, sourceID string) (domain.LDAPSyncOptions, error) {
	return s.ldapSyncOptions(ctx, s.db, sourceID)
}

// SaveLDAPSyncOptions stores whether disappeared users are disabled and the share that holds disabling back.
func (s *Store) SaveLDAPSyncOptions(ctx context.Context, actorID, sourceID string, deactivateMissing bool, guardPercent int, remote string) error {
	if guardPercent < 1 || guardPercent > 100 {
		return fmt.Errorf("the safety threshold must be between 1 and 100 percent (100 turns it off)")
	}
	var found int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM ldap_sources WHERE id=$1`), sourceID).Scan(&found); err != nil || found == 0 {
		return fmt.Errorf("LDAP source not found")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO ldap_source_sync_options(source_id,deactivate_missing,guard_percent) VALUES($1,$2,$3) ON CONFLICT(source_id) DO UPDATE SET deactivate_missing=excluded.deactivate_missing,guard_percent=excluded.guard_percent`), sourceID, deactivateMissing, guardPercent); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "ldap_source.sync_options_changed", remote, map[string]any{"source_id": sourceID, "deactivate_missing": deactivateMissing, "guard_percent": guardPercent})
}

func (s *Store) loadLDAPSyncOptions(ctx context.Context, source *domain.LDAPSource) error {
	options, err := s.ldapSyncOptions(ctx, s.db, source.ID)
	source.Sync = options
	return err
}

func (s *Store) ldapUserStates(ctx context.Context, tx *sql.Tx, sourceID string) (map[string]ldapUserState, error) {
	rows, err := tx.QueryContext(ctx, s.query(`SELECT user_id,missing_since,disabled_by_sync,dismissed,reason FROM ldap_user_states WHERE source_id=$1`), sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ldapUserState{}
	for rows.Next() {
		var id string
		var st ldapUserState
		var since sql.NullTime
		if err = rows.Scan(&id, &since, &st.DisabledBySync, &st.Dismissed, &st.Reason); err != nil {
			return nil, err
		}
		if since.Valid {
			v := since.Time
			st.MissingSince = &v
		}
		out[id] = st
	}
	return out, rows.Err()
}

// ldapGuardTrips reports whether so many users vanished at once that disabling them should wait for a person.
func ldapGuardTrips(missing, linked, returned, guardPercent int) bool {
	if missing == 0 || guardPercent >= 100 {
		return false
	}
	if returned == 0 && linked > 0 {
		return true
	} // an empty answer is almost never real
	return linked >= minimumUsersForGuard && missing*100 > guardPercent*linked
}

// ldapSyncEvent is an audit event to write once the synchronization has been committed.
type ldapSyncEvent struct {
	name    string
	payload map[string]any
}

// ldapMissingReasons asks the directory, before any transaction is open, why users it used to return are gone.
func (s *Store) ldapMissingReasons(ctx context.Context, sourceID string, snapshot domain.ExternalLDAPSnapshot, seen map[string]bool) map[string]string {
	if snapshot.Diagnose == nil {
		return nil
	}
	known := map[string]bool{}
	if rows, err := s.db.QueryContext(ctx, s.query(`SELECT user_id FROM ldap_user_states WHERE source_id=$1 AND missing_since IS NOT NULL`), sourceID); err == nil {
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				known[id] = true
			}
		}
		rows.Close()
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT external_dn,user_id FROM external_ldap_users WHERE source_id=$1`), sourceID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ask []string
	for rows.Next() {
		var dn, id string
		if rows.Scan(&dn, &id) != nil {
			continue
		}
		if !seen[strings.ToLower(dn)] && !known[id] {
			ask = append(ask, dn)
		}
	}
	sort.Strings(ask)
	if len(ask) == 0 {
		return nil
	}
	out := map[string]string{}
	for dn, reason := range snapshot.Diagnose(ask) {
		out[strings.ToLower(dn)] = reason
	}
	return out
}

// ListMissingLDAPUsers lists users that disappeared from their LDAP source and have not been dismissed, newest first.
func (s *Store) ListMissingLDAPUsers(ctx context.Context) ([]domain.MissingLDAPUser, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT st.source_id,ls.name,st.user_id,u.username,u.display_name,u.email,st.external_dn,st.reason,st.missing_since,u.active
        FROM ldap_user_states st JOIN users u ON u.id=st.user_id JOIN ldap_sources ls ON ls.id=st.source_id
        WHERE st.missing_since IS NOT NULL AND st.dismissed=`+s.boolLiteral(false)+` ORDER BY st.missing_since DESC, lower(u.username)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.MissingLDAPUser
	for rows.Next() {
		var m domain.MissingLDAPUser
		if err = rows.Scan(&m.SourceID, &m.SourceName, &m.UserID, &m.Username, &m.DisplayName, &m.Email, &m.ExternalDN, &m.Reason, &m.MissingSince, &m.Active); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) boolLiteral(v bool) string {
	if s.dialect == "postgres" {
		if v {
			return "true"
		}
		return "false"
	}
	if v {
		return "1"
	}
	return "0"
}

// LDAPSyncHold names a source whose last synchronization held disabling back.
type LDAPSyncHold struct {
	SourceID, SourceName, Note string
	At                         time.Time
}

// ListLDAPSyncHolds lists the sources whose latest synchronization was held back by the safety check.
func (s *Store) ListLDAPSyncHolds(ctx context.Context) ([]LDAPSyncHold, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT o.source_id,ls.name,o.guard_note,o.guard_at FROM ldap_source_sync_options o JOIN ldap_sources ls ON ls.id=o.source_id WHERE o.guard_at IS NOT NULL ORDER BY lower(ls.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LDAPSyncHold
	for rows.Next() {
		var h LDAPSyncHold
		if err = rows.Scan(&h.SourceID, &h.SourceName, &h.Note, &h.At); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) missingUser(ctx context.Context, tx *sql.Tx, sourceID, userID string) (username string, active, admin bool, err error) {
	var inList int
	if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM ldap_user_states WHERE source_id=$1 AND user_id=$2 AND missing_since IS NOT NULL`), sourceID, userID).Scan(&inList); err != nil {
		return
	}
	if inList == 0 {
		err = fmt.Errorf("this user is not on the list of users missing from the directory")
		return
	}
	if err = tx.QueryRowContext(ctx, s.query(`SELECT username,active FROM users WHERE id=$1`), userID).Scan(&username, &active); err != nil {
		return
	}
	// An administrator through an admin group counts, not just the is_admin flag.
	admin, err = effectiveAdminTx(ctx, tx, s, userID)
	return
}

// DisableMissingLDAPUser disables the account of a user that has disappeared from the directory, for example
// one the safety check held back. The user is enabled again by a later synchronization that finds them.
func (s *Store) DisableMissingLDAPUser(ctx context.Context, actorID, sourceID, userID, remote string) error {
	if err := s.requireAffectsUser(ctx, userID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	username, active, admin, err := s.missingUser(ctx, tx, sourceID, userID)
	if err != nil {
		return err
	}
	if active {
		if admin {
			if n, cerr := s.activeAdminCount(ctx, tx, userID); cerr != nil {
				return cerr
			} else if n == 0 {
				return fmt.Errorf("the last active administrator cannot be disabled")
			}
		}
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET active=`+s.boolLiteral(false)+`,updated_at=CURRENT_TIMESTAMP WHERE id=$1`), userID); err != nil {
			return err
		}
		if err = s.revokeUserCredentials(ctx, tx, userID); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, s.query(`UPDATE ldap_user_states SET disabled_by_sync=`+s.boolLiteral(true)+` WHERE source_id=$1 AND user_id=$2`), sourceID, userID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "ldap_source.missing_user_disabled", remote, map[string]any{"source_id": sourceID, "user_id": userID, "username": username})
}

// DisableAllMissingLDAPUsers disables every listed user of a source that is still active, after a person has
// looked at a synchronization the safety check held back. It returns how many accounts it disabled.
func (s *Store) DisableAllMissingLDAPUsers(ctx context.Context, actorID, sourceID, remote string) (int, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT st.user_id FROM ldap_user_states st JOIN users u ON u.id=st.user_id WHERE st.source_id=$1 AND st.missing_since IS NOT NULL AND st.dismissed=`+s.boolLiteral(false)+` AND u.active=`+s.boolLiteral(true)), sourceID)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	done := 0
	for _, id := range ids {
		if err = s.DisableMissingLDAPUser(ctx, actorID, sourceID, id, remote); err != nil {
			continue
		} // the last administrator, for one, stays
		done++
	}
	if _, err = s.db.ExecContext(ctx, s.query(`UPDATE ldap_source_sync_options SET guard_note='',guard_at=NULL WHERE source_id=$1`), sourceID); err != nil {
		return done, err
	}
	return done, nil
}

// DismissMissingLDAPUser takes a user off the Deleted users list without changing the account.
func (s *Store) DismissMissingLDAPUser(ctx context.Context, actorID, sourceID, userID, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE ldap_user_states SET dismissed=`+s.boolLiteral(true)+` WHERE source_id=$1 AND user_id=$2 AND missing_since IS NOT NULL`), sourceID, userID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("this user is not on the list of users missing from the directory")
	}
	return s.Audit(ctx, actorID, "ldap_source.missing_user_dismissed", remote, map[string]any{"source_id": sourceID, "user_id": userID})
}

// DeleteMissingLDAPUser removes the account of a user that is gone from the directory and already disabled.
func (s *Store) DeleteMissingLDAPUser(ctx context.Context, actorID, sourceID, userID, remote string) error {
	if err := s.requireAffectsUser(ctx, userID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	username, active, admin, err := s.missingUser(ctx, tx, sourceID, userID)
	if err != nil {
		return err
	}
	if active {
		return fmt.Errorf("disable the account first")
	}
	if admin {
		return fmt.Errorf("an administrator account cannot be deleted here: remove the administrator role first")
	}
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM users WHERE id=$1`), userID); err != nil {
		return fmt.Errorf("the account is still referenced (for example by certificate requests), so it stays disabled: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "user.deleted", remote, map[string]any{"user_id": userID, "username": username, "source_id": sourceID, "reason": "missing from the LDAP directory"})
}
