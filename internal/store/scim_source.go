package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/scimsource"
)

func (s *Store) CreateSCIMSource(ctx context.Context, actorID, name, baseURL, token, remote string) error {
	src := domain.SCIMSource{Name: strings.TrimSpace(name), BaseURL: strings.TrimSpace(baseURL), Token: strings.TrimSpace(token)}
	if src.Name == "" || len(src.Name) > 100 {
		return fmt.Errorf("name must contain 1 to 100 characters")
	}
	if err := scimsource.Validate(src); err != nil {
		return err
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	if src.Token, err = s.sealSecret("SCIM source:"+id, src.Token); err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO scim_sources(id,name,base_url,token) VALUES($1,$2,$3,$4)`), id, src.Name, src.BaseURL, src.Token); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "scim_source.created", remote, map[string]any{"source_id": id, "name": src.Name})
}

// ListSCIMSources omits tokens.
func (s *Store) ListSCIMSources(ctx context.Context) ([]domain.SCIMSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,base_url,active,last_status,last_checked_at,last_user_count,last_group_count FROM scim_sources ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.SCIMSource
	for rows.Next() {
		var src domain.SCIMSource
		var checked sql.NullTime
		if err = rows.Scan(&src.ID, &src.Name, &src.BaseURL, &src.Active, &src.LastStatus, &checked, &src.LastUserCount, &src.LastGroupCount); err != nil {
			return nil, err
		}
		if checked.Valid {
			t := checked.Time
			src.LastCheckedAt = &t
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

// SCIMSource returns one source including its token, for the sync job.
func (s *Store) SCIMSource(ctx context.Context, id string) (domain.SCIMSource, error) {
	var src domain.SCIMSource
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,base_url,token,active FROM scim_sources WHERE id=$1`), id).Scan(&src.ID, &src.Name, &src.BaseURL, &src.Token, &src.Active)
	if err == sql.ErrNoRows {
		return src, fmt.Errorf("SCIM source not found")
	}
	if err == nil {
		src.Token, err = s.openSecret("SCIM source:"+src.ID, src.Token)
	}
	return src, err
}

func (s *Store) SetSCIMSourceActive(ctx context.Context, actorID, id string, active bool, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE scim_sources SET active=$1 WHERE id=$2`), active, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("SCIM source not found")
	}
	return s.Audit(ctx, actorID, "scim_source.status_changed", remote, map[string]any{"source_id": id, "active": active})
}

// DeleteSCIMSource removes the source and its links. Imported users stay but are
// disabled, since nothing authoritative vouches for them any more; imported
// groups stay as ordinary groups.
func (s *Store) DeleteSCIMSource(ctx context.Context, actorID, id, remote string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, s.query(`SELECT user_id FROM external_scim_users WHERE source_id=$1`), id)
	if err != nil {
		return err
	}
	var users []string
	for rows.Next() {
		var u string
		if err = rows.Scan(&u); err != nil {
			rows.Close()
			return err
		}
		users = append(users, u)
	}
	rows.Close()
	disabled := 0
	for _, u := range users {
		// Deleting a source must not be a way to lock out administrators or accounts the actor outranks: those are
		// only unlinked and stay as they are.
		if admin, aerr := effectiveAdminTx(ctx, tx, s, u); aerr != nil {
			return aerr
		} else if admin || s.requireAffectsUser(ctx, u) != nil {
			continue
		}
		disabled++
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET active=false,updated_at=CURRENT_TIMESTAMP WHERE id=$1`), u); err != nil {
			return err
		}
		if err = s.revokeUserCredentials(ctx, tx, u); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM scim_sources WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("SCIM source not found")
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "scim_source.deleted", remote, map[string]any{"source_id": id, "disabled_users": disabled, "linked_users": len(users)})
}

// RecordSCIMSourceStatus stores the outcome of a test or synchronization.
func (s *Store) RecordSCIMSourceStatus(ctx context.Context, id, status string, users, groups int) error {
	if len(status) > 500 {
		status = status[:500]
	}
	_, err := s.db.ExecContext(ctx, s.query(`UPDATE scim_sources SET last_status=$1,last_checked_at=$2,last_user_count=$3,last_group_count=$4 WHERE id=$5`), status, time.Now().UTC(), users, groups, id)
	return err
}

// SyncSCIMSource reconciles local users and groups with a snapshot. Users and
// groups whose names clash with unlinked local ones are skipped, never taken
// over, and counted in the returned summary. Users missing from the snapshot
// are disabled with their sessions and tokens revoked.
func (s *Store) SyncSCIMSource(ctx context.Context, sourceID string, snap domain.SCIMSnapshot) (string, error) {
	// Safeguards shared with the LDAP synchronization: the upstream never re-enables an account an administrator
	// disabled, never disables an administrator or most of the users at once, never changes membership of groups that
	// confer administrator rights unless an administrator started the run, and never deletes a group that carries
	// role grants.
	adminInitiated, err := s.syncAdminInitiated(ctx)
	if err != nil {
		return "", err
	}
	delegateInitiated, err := s.syncDelegateInitiated(ctx)
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	userLinks, err := linkedIDs(ctx, tx, s.query(`SELECT external_id,user_id FROM external_scim_users WHERE source_id=$1`), sourceID)
	if err != nil {
		return "", err
	}
	groupLinks, err := linkedIDs(ctx, tx, s.query(`SELECT external_id,group_id FROM external_scim_groups WHERE source_id=$1`), sourceID)
	if err != nil {
		return "", err
	}
	skipped := 0
	var events []map[string]any
	seenUsers, seenGroups := map[string]bool{}, map[string]bool{}
	userByExternal := map[string]string{}
	for _, u := range snap.Users {
		seenUsers[u.ID] = true
		if !validSCIMUserName(u.UserName) {
			skipped++ // not a canonical name: never turned into an account
			continue
		}
		userID := userLinks[u.ID]
		var clash int
		if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(username)=lower($1) AND id<>$2`), u.UserName, userID).Scan(&clash); err != nil {
			return "", err
		}
		if userID == "" {
			if !u.Active {
				continue
			}
			if clash > 0 {
				skipped++
				continue
			}
			if userID, err = randomUUID(); err != nil {
				return "", err
			}
			email := u.Email
			if taken, takenErr := emailTakenByOther(ctx, tx, s, email, userID); takenErr != nil {
				return "", takenErr
			} else if taken {
				email = "" // an address another account uses would let this one impersonate it in applications
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash,active) VALUES($1,$2,$3,$4,$5,true)`), userID, u.UserName, email, u.DisplayName, unusablePasswordHash); err != nil {
				return "", err
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO external_scim_users(source_id,external_id,user_id) VALUES($1,$2,$3)`), sourceID, u.ID, userID); err != nil {
				return "", err
			}
		} else {
			username := u.UserName
			if clash > 0 {
				skipped++
				username = ""
			}
			if username != "" {
				if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET username=$1 WHERE id=$2`), username, userID); err != nil {
					return "", err
				}
			}
			var currentEmail string
			if err = tx.QueryRowContext(ctx, s.query(`SELECT email FROM users WHERE id=$1`), userID).Scan(&currentEmail); err != nil {
				return "", err
			}
			email := u.Email
			if email != currentEmail {
				if taken, takenErr := emailTakenByOther(ctx, tx, s, email, userID); takenErr != nil {
					return "", takenErr
				} else if taken {
					email = currentEmail
				}
			}
			if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET email=$1,display_name=$2,updated_at=CURRENT_TIMESTAMP WHERE id=$3`), email, u.DisplayName, userID); err != nil {
				return "", err
			}
			// The upstream can switch an account off, never back on: re-enabling is an administrator's decision
			// (the account may have been disabled here because it was compromised).
			if !u.Active {
				if admin, adminErr := effectiveAdminTx(ctx, tx, s, userID); adminErr != nil {
					return "", adminErr
				} else if !admin {
					if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET active=false,updated_at=CURRENT_TIMESTAMP WHERE id=$1`), userID); err != nil {
						return "", err
					}
					if err = s.revokeUserCredentials(ctx, tx, userID); err != nil {
						return "", err
					}
				}
			}
		}
		userByExternal[u.ID] = userID
	}
	disabled, heldBack := 0, false
	var gone []string
	for external, userID := range userLinks {
		if !seenUsers[external] {
			gone = append(gone, userID)
		}
	}
	// More than half of the linked users vanishing at once almost always means a wrong filter or token, not a
	// departure of most of the organisation: hold the disabling back and say so.
	if len(userLinks) > 2 && len(gone)*2 > len(userLinks) {
		heldBack = true
	}
	for _, userID := range gone {
		if heldBack {
			break
		}
		if admin, adminErr := effectiveAdminTx(ctx, tx, s, userID); adminErr != nil {
			return "", adminErr
		} else if admin {
			continue // an administrator is never disabled by a synchronization
		}
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET active=false,updated_at=CURRENT_TIMESTAMP WHERE id=$1 AND active=true`), userID); err != nil {
			return "", err
		}
		if err = s.revokeUserCredentials(ctx, tx, userID); err != nil {
			return "", err
		}
		disabled++
	}
	groupByExternal := map[string]string{}
	for _, g := range snap.Groups {
		seenGroups[g.ID] = true
		groupID := groupLinks[g.ID]
		var clash int
		if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE lower(name)=lower($1) AND id<>$2`), g.DisplayName, groupID).Scan(&clash); err != nil {
			return "", err
		}
		if clash > 0 {
			skipped++
			continue
		}
		if groupID == "" {
			if groupID, err = randomUUID(); err != nil {
				return "", err
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO groups(id,name) VALUES($1,$2)`), groupID, g.DisplayName); err != nil {
				return "", err
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO group_profiles(group_id,description) VALUES($1,$2)`), groupID, "Synchronized from external SCIM"); err != nil {
				return "", err
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO external_scim_groups(source_id,external_id,group_id) VALUES($1,$2,$3)`), sourceID, g.ID, groupID); err != nil {
				return "", err
			}
		} else if _, err = tx.ExecContext(ctx, s.query(`UPDATE groups SET name=$1 WHERE id=$2`), g.DisplayName, groupID); err != nil {
			return "", err
		}
		groupByExternal[g.ID] = groupID
	}
	for external, groupID := range groupLinks {
		if seenGroups[external] {
			continue
		}
		var roleGrants, adminGroup int
		if err = tx.QueryRowContext(ctx, s.query(`SELECT (SELECT COUNT(*) FROM group_roles WHERE group_id=$1),(SELECT COUNT(*) FROM admin_groups WHERE group_id=$1)`), groupID).Scan(&roleGrants, &adminGroup); err != nil {
			return "", err
		}
		if roleGrants+adminGroup > 0 {
			// Deleting it would silently remove the permissions it carries. Keep it as a local group and let an
			// administrator decide.
			if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM external_scim_groups WHERE source_id=$1 AND group_id=$2`), sourceID, groupID); err != nil {
				return "", err
			}
			continue
		}
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM role_permission_scopes WHERE resource_kind='group' AND resource_id=$1`), groupID); err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM groups WHERE id=$1`), groupID); err != nil {
			return "", err
		}
	}
	for _, g := range snap.Groups {
		groupID := groupByExternal[g.ID]
		if groupID == "" {
			continue
		}
		if adminInitiated {
			// an administrator's run approves the group with the rights it has now, for unattended runs (LD-9)
			if err = s.approveSyncedGroup(ctx, tx, sourceID, groupID, actorUserID(ctx)); err != nil {
				return "", err
			}
		}
		if !adminInitiated {
			var grants int
			if err = tx.QueryRowContext(ctx, s.query(`WITH RECURSIVE up(id) AS (SELECT $1 UNION SELECT p.parent_group_id FROM group_parents p JOIN up ON p.child_group_id=up.id) SELECT COUNT(*) FROM up JOIN admin_groups a ON a.group_id=up.id`), groupID).Scan(&grants); err != nil {
				return "", err
			}
			if grants > 0 {
				events = append(events, map[string]any{"source_id": sourceID, "group_id": groupID})
				continue // membership of an administrator group changes only when an administrator runs the synchronization
			}
			if delegateInitiated {
				if carries, cerr := groupCarriesRole(ctx, s, tx, groupID); cerr != nil {
					return "", cerr
				} else if carries {
					events = append(events, map[string]any{"source_id": sourceID, "group_id": groupID, "reason": "carries roles"})
					continue // a delegate's run does not change who holds a role through the directory
				}
			}
			if !delegateInitiated {
				if approved, aerr := s.syncGroupApproved(ctx, tx, sourceID, groupID); aerr != nil {
					return "", aerr
				} else if !approved {
					events = append(events, map[string]any{"source_id": sourceID, "group_id": groupID, "reason": "rights not approved by an administrator's run"})
					continue // an unattended run changes a group with rights only after an administrator's run approved it
				}
			}
		}
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM group_memberships WHERE group_id=$1`), groupID); err != nil {
			return "", err
		}
		for _, member := range g.MemberIDs {
			userID := userByExternal[member]
			if userID == "" {
				continue
			} // a member that is not imported (skipped, inactive or a nested group)
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO group_memberships(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING`), userID, groupID); err != nil {
				return "", err
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	summary := fmt.Sprintf("synchronized %d users and %d groups", len(snap.Users), len(snap.Groups))
	if skipped > 0 {
		summary += fmt.Sprintf("; skipped %d with names that clash with local accounts", skipped)
	}
	if disabled > 0 {
		summary += fmt.Sprintf("; disabled %d removed users", disabled)
	}
	if heldBack {
		summary += fmt.Sprintf("; %d of %d linked users were missing, so none were disabled (check the source's filter and token)", len(gone), len(userLinks))
		_ = s.Audit(ctx, actorUserID(ctx), "scim_source.sync_held_back", "", map[string]any{"source_id": sourceID, "missing": len(gone), "linked": len(userLinks)})
	}
	for _, held := range events {
		_ = s.Audit(ctx, actorUserID(ctx), "scim_source.admin_group_held", "", held)
	}
	_ = s.Audit(ctx, actorUserID(ctx), "scim_source.sync_succeeded", "", map[string]any{"source_id": sourceID, "users": len(snap.Users), "groups": len(snap.Groups), "skipped": skipped, "disabled": disabled})
	return summary, nil
}

// SyncSCIMSourceNow fetches and synchronizes one source and records the outcome.
func (s *Store) SyncSCIMSourceNow(ctx context.Context, id string) (string, error) {
	src, err := s.SCIMSource(ctx, id)
	if err != nil {
		return "", err
	}
	snap, err := scimsource.Fetch(ctx, src)
	if err == nil {
		var summary string
		if summary, err = s.SyncSCIMSource(ctx, id, snap); err == nil {
			_ = s.RecordSCIMSourceStatus(ctx, id, summary, len(snap.Users), len(snap.Groups))
			return summary, nil
		}
	}
	_ = s.RecordSCIMSourceStatus(ctx, id, "failed: "+err.Error(), 0, 0)
	_ = s.Audit(ctx, "", "scim_source.sync_failed", "", map[string]any{"source_id": id, "error": err.Error()})
	return "", err
}

func (s *Store) runSCIMSync(ctx context.Context, _ int) (string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM scim_sources WHERE active=true`)
	if err != nil {
		return "", err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return "", err
		}
		ids = append(ids, id)
	}
	rows.Close()
	failed := 0
	for _, id := range ids {
		if _, err = s.SyncSCIMSourceNow(ctx, id); err != nil {
			failed++
		}
	}
	if failed > 0 {
		return "", fmt.Errorf("%d of %d sources failed; see each source's status", failed, len(ids))
	}
	return fmt.Sprintf("synchronized %d sources", len(ids)), nil
}

// TestSCIMSource reads the source without changing anything and reports its size.
func (s *Store) TestSCIMSource(ctx context.Context, id string) (users, groups int, err error) {
	src, err := s.SCIMSource(ctx, id)
	if err != nil {
		return 0, 0, err
	}
	snap, err := scimsource.Fetch(ctx, src)
	if err != nil {
		_ = s.RecordSCIMSourceStatus(ctx, id, "test failed: "+err.Error(), 0, 0)
		return 0, 0, err
	}
	_ = s.RecordSCIMSourceStatus(ctx, id, fmt.Sprintf("test succeeded: %d users, %d groups", len(snap.Users), len(snap.Groups)), len(snap.Users), len(snap.Groups))
	return len(snap.Users), len(snap.Groups), nil
}

// effectiveAdminTx is IsEffectiveAdmin inside a transaction.
func effectiveAdminTx(ctx context.Context, tx *sql.Tx, s *Store, userID string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, s.query(effectiveGroupsCTE+`SELECT (SELECT COUNT(*) FROM users WHERE id=$1 AND is_admin=true)+(SELECT COUNT(*) FROM effective_groups eg JOIN admin_groups ag ON ag.group_id=eg.id)`), userID).Scan(&n)
	return n > 0, err
}
