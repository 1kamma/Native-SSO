package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
)

func (s *Store) ListLDAPSources(ctx context.Context) ([]domain.LDAPSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT s.id,s.name,s.url,s.start_tls,s.base_dn,s.user_base_dn,s.group_base_dn,s.user_filter,s.group_filter,s.username_attr,s.email_attr,s.display_name_attr,s.group_name_attr,s.group_member_attr,s.bind_dn,s.active,s.last_status,s.last_user_count,s.last_group_count,s.last_checked_at,s.created_at,COALESCE(sc.interval_minutes,0),sc.next_sync_at,sc.last_sync_at,COALESCE(wb.profile,false),COALESCE(wb.password_mode,''),COALESCE(i.mode,'dn'),COALESCE(i.attr,'') FROM ldap_sources s LEFT JOIN ldap_source_schedules sc ON sc.source_id=s.id LEFT JOIN ldap_source_writeback wb ON wb.source_id=s.id LEFT JOIN ldap_source_identity i ON i.source_id=s.id ORDER BY lower(s.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sources []domain.LDAPSource
	for rows.Next() {
		var source domain.LDAPSource
		var checked, nextSync, lastSync sql.NullTime
		if err = rows.Scan(&source.ID, &source.Name, &source.URL, &source.StartTLS, &source.BaseDN, &source.UserBaseDN, &source.GroupBaseDN, &source.UserFilter, &source.GroupFilter, &source.UsernameAttr, &source.EmailAttr, &source.DisplayNameAttr, &source.GroupNameAttr, &source.GroupMemberAttr, &source.BindDN, &source.Active, &source.LastStatus, &source.LastUserCount, &source.LastGroupCount, &checked, &source.CreatedAt, &source.SyncIntervalMinutes, &nextSync, &lastSync, &source.WriteProfile, &source.PasswordWrite, &source.IdentityMode, &source.IdentityAttr); err != nil {
			return nil, err
		}
		if checked.Valid {
			value := checked.Time
			source.LastCheckedAt = &value
		}
		if nextSync.Valid {
			value := nextSync.Time
			source.NextSyncAt = &value
		}
		if lastSync.Valid {
			value := lastSync.Time
			source.LastSyncAt = &value
		}
		sources = append(sources, source)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range sources {
		if err = s.loadLDAPProvisioning(ctx, &sources[i]); err != nil {
			return nil, err
		}
		if err = s.loadLDAPSyncOptions(ctx, &sources[i]); err != nil {
			return nil, err
		}
	}
	return sources, nil
}

func (s *Store) SyncLDAPSource(ctx context.Context, actorID, sourceID string, snapshot domain.ExternalLDAPSnapshot, remote string) error {
	// Membership of groups that confer administrator rights changes only when an administrator started the
	// synchronization. A scheduled run, or one started by a delegated user, holds those groups back: whoever controls
	// the directory entries could otherwise promote themselves just by being listed in the group.
	adminInitiated, aerr := s.syncAdminInitiated(ctx)
	if aerr != nil {
		return aerr
	}
	delegateInitiated, derr := s.syncDelegateInitiated(ctx)
	if derr != nil {
		return derr
	}
	// Entries whose username is not canonical (invisible characters, absurd length) are left out rather than turned
	// into look-alike accounts.
	usable := snapshot.Users[:0:0]
	for _, user := range snapshot.Users {
		if name, nameErr := NormalizeUsername(user.Username); nameErr == nil {
			user.Username = name
			usable = append(usable, user)
		}
	}
	snapshot.Users = usable
	seenUsers, seenGroups := map[string]bool{}, map[string]bool{}
	for _, user := range snapshot.Users {
		key := strings.ToLower(strings.TrimSpace(user.DN))
		username := strings.TrimSpace(user.Username)
		if key == "" || username == "" {
			return fmt.Errorf("LDAP user DN and username are required")
		}
		if seenUsers[key] {
			return fmt.Errorf("LDAP source returned duplicate user DN %q", user.DN)
		}
		seenUsers[key] = true
	}
	for _, group := range snapshot.Groups {
		key := strings.ToLower(strings.TrimSpace(group.DN))
		name := strings.TrimSpace(group.Name)
		if key == "" || name == "" {
			return fmt.Errorf("LDAP group DN and name are required")
		}
		if seenGroups[key] {
			return fmt.Errorf("LDAP source returned duplicate group DN %q", group.DN)
		}
		seenGroups[key] = true
	}
	if err := validateLDAPGroupGraph(snapshot.Groups, seenGroups); err != nil {
		return err
	}
	reasons := s.ldapMissingReasons(ctx, sourceID, snapshot, seenUsers)
	identityMode, _, err := s.ldapIdentity(ctx, s.db, sourceID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	userLinks, err := linkedIDs(ctx, tx, s.query(`SELECT external_dn,user_id FROM external_ldap_users WHERE source_id=$1`), sourceID)
	if err != nil {
		return err
	}
	groupLinks, err := linkedIDs(ctx, tx, s.query(`SELECT external_dn,group_id FROM external_ldap_groups WHERE source_id=$1`), sourceID)
	if err != nil {
		return err
	}
	options, err := s.ldapSyncOptions(ctx, tx, sourceID)
	if err != nil {
		return err
	}
	states, err := s.ldapUserStates(ctx, tx, sourceID)
	if err != nil {
		return err
	}
	linkedBefore := len(userLinks)
	// Accounts are matched to entries by the key the source is configured to use (a unique ID, or the login name),
	// so that an entry that is renamed or moved keeps its account. Entries that share a key are left out and reported:
	// no one of them can be told from the other.
	type keyed struct{ id, dn string }
	keyLinks := map[string]keyed{}
	duplicateKeys := map[string]bool{}
	if identityMode != domain.LDAPIdentityDN {
		rows, qerr := tx.QueryContext(ctx, s.query(`SELECT k.external_key,k.user_id,lower(e.external_dn) FROM ldap_user_keys k JOIN external_ldap_users e ON e.source_id=k.source_id AND e.user_id=k.user_id WHERE k.source_id=$1`), sourceID)
		if qerr != nil {
			return qerr
		}
		for rows.Next() {
			var key, id, dn string
			if err = rows.Scan(&key, &id, &dn); err != nil {
				rows.Close()
				return err
			}
			keyLinks[key] = keyed{id, dn}
		}
		rows.Close()
		seenKeys := map[string]bool{}
		for _, user := range snapshot.Users {
			if key := ldapIdentityKey(identityMode, user); key != "" {
				if seenKeys[key] {
					duplicateKeys[key] = true
				}
				seenKeys[key] = true
			}
		}
	}
	// A user that moved in the directory keeps the username under a new DN: follow it instead of failing or disabling it.
	type linked struct{ dn, id string }
	moveCandidates := map[string]linked{}
	if rows, qerr := tx.QueryContext(ctx, s.query(`SELECT e.external_dn,u.id,lower(u.username) FROM external_ldap_users e JOIN users u ON u.id=e.user_id WHERE e.source_id=$1`), sourceID); qerr != nil {
		return qerr
	} else {
		for rows.Next() {
			var dn, id, name string
			if err = rows.Scan(&dn, &id, &name); err != nil {
				rows.Close()
				return err
			}
			if !seenUsers[strings.ToLower(dn)] {
				moveCandidates[name] = linked{strings.ToLower(dn), id}
			}
		}
		rows.Close()
	}
	var events []ldapSyncEvent
	restored, moved := 0, 0
	userByMember := map[string]string{}
	withoutKey := 0
	for _, user := range snapshot.Users {
		dn, username := strings.ToLower(strings.TrimSpace(user.DN)), strings.TrimSpace(user.Username)
		key := ldapIdentityKey(identityMode, user)
		if identityMode != domain.LDAPIdentityDN && key == "" {
			withoutKey++
		}
		if key != "" && duplicateKeys[key] {
			events = append(events, ldapSyncEvent{"ldap_source.identity_duplicate", map[string]any{"source_id": sourceID, "username": username, "dn": dn, "identity": identityMode}})
			continue
		}
		userID := userLinks[dn]
		if linked, ok := keyLinks[key]; ok && key != "" {
			switch {
			case userID != "" && userID != linked.id:
				// This DN is linked to one account and the key to another: do not guess.
				events = append(events, ldapSyncEvent{"ldap_source.identity_conflict", map[string]any{"source_id": sourceID, "username": username, "dn": dn, "identity": identityMode}})
				continue
			case userID == "":
				// The key identifies an account whose entry has a different DN now: it was renamed or moved. A unique ID
				// cannot be chosen by the entry's owner, so it may carry any account, an administrator's included. A
				// login name can be edited in the directory, so an administrator's account is held, as for any move.
				if identityMode == domain.LDAPIdentityLogin {
					if admin, aerr := effectiveAdminTx(ctx, tx, s, linked.id); aerr != nil {
						return aerr
					} else if admin {
						events = append(events, ldapSyncEvent{"ldap_source.user_move_held", map[string]any{"source_id": sourceID, "user_id": linked.id, "username": username, "from": linked.dn, "to": dn}})
						continue
					}
				}
				userID = linked.id
				if _, err = tx.ExecContext(ctx, s.query(`UPDATE external_ldap_users SET external_dn=$1 WHERE source_id=$2 AND user_id=$3`), dn, sourceID, userID); err != nil {
					return err
				}
				delete(userLinks, linked.dn)
				userLinks[dn] = userID
				for name, candidate := range moveCandidates {
					if candidate.id == userID {
						delete(moveCandidates, name)
					}
				}
				moved++
				events = append(events, ldapSyncEvent{"ldap_source.user_moved", map[string]any{"source_id": sourceID, "user_id": userID, "username": username, "from": linked.dn, "to": dn, "matched_by": identityMode}})
			}
		}
		if userID == "" {
			if old, ok := moveCandidates[strings.ToLower(username)]; ok {
				// An entry that merely carries the same username must not take over a privileged account: moving
				// one is held until an administrator relinks it. The account shows as missing meanwhile.
				if admin, aerr := effectiveAdminTx(ctx, tx, s, old.id); aerr != nil {
					return aerr
				} else if admin {
					events = append(events, ldapSyncEvent{"ldap_source.user_move_held", map[string]any{"source_id": sourceID, "user_id": old.id, "username": username, "from": old.dn, "to": dn}})
					continue
				}
				userID = old.id
				if _, err = tx.ExecContext(ctx, s.query(`UPDATE external_ldap_users SET external_dn=$1 WHERE source_id=$2 AND user_id=$3`), dn, sourceID, userID); err != nil {
					return err
				}
				delete(userLinks, old.dn)
				userLinks[dn] = userID
				delete(moveCandidates, strings.ToLower(username))
				moved++
				events = append(events, ldapSyncEvent{"ldap_source.user_moved", map[string]any{"source_id": sourceID, "user_id": userID, "username": username, "from": old.dn, "to": dn}})
			}
		}
		if userID == "" {
			var count int
			if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(username)=lower($1)`), username).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				// One clashing name (a squatted or local account) must not abort the whole sync, which would stop
				// imports, attribute changes and the disabling of removed users. Skip it and report it.
				events = append(events, ldapSyncEvent{"ldap_source.import_refused", map[string]any{"source_id": sourceID, "username": username, "dn": dn}})
				continue
			}
			userID, err = randomUUID()
			if err != nil {
				return err
			}
			email := user.Email
			if taken, takenErr := emailTakenByOther(ctx, tx, s, email, userID); takenErr != nil {
				return takenErr
			} else if taken {
				// An address another account already uses would let this entry impersonate that account in applications
				// that identify people by email. Import the user without it.
				email = ""
				events = append(events, ldapSyncEvent{"ldap_source.email_refused", map[string]any{"source_id": sourceID, "username": username, "email": user.Email}})
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash,active) VALUES($1,$2,$3,$4,$5,true)`), userID, username, email, user.DisplayName, unusablePasswordHash); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO external_ldap_users(source_id,external_dn,user_id) VALUES($1,$2,$3)`), sourceID, dn, userID); err != nil {
				return err
			}
		} else {
			// The account's enabled state is not touched here: an administrator who disabled a user keeps them disabled.
			var currentName, currentEmail string
			if err = tx.QueryRowContext(ctx, s.query(`SELECT username,email FROM users WHERE id=$1`), userID).Scan(&currentName, &currentEmail); err != nil {
				return err
			}
			newName, newEmail := username, user.Email
			if !strings.EqualFold(newName, currentName) || newName != currentName {
				var clash int
				if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(username)=lower($1) AND id<>$2`), newName, userID).Scan(&clash); err != nil {
					return err
				}
				if clash > 0 {
					// Renaming onto a name another account holds (differing only in case, say) would make every case-insensitive
					// lookup ambiguous, and could hand this entry the other account's rights downstream. Keep the old name.
					events = append(events, ldapSyncEvent{"ldap_source.rename_refused", map[string]any{"source_id": sourceID, "user_id": userID, "from": currentName, "to": newName}})
					newName = currentName
				}
			}
			if newEmail != currentEmail {
				if taken, takenErr := emailTakenByOther(ctx, tx, s, newEmail, userID); takenErr != nil {
					return takenErr
				} else if taken {
					events = append(events, ldapSyncEvent{"ldap_source.email_refused", map[string]any{"source_id": sourceID, "user_id": userID, "email": newEmail}})
					newEmail = currentEmail
				}
			}
			if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET username=$1,email=$2,display_name=$3,updated_at=CURRENT_TIMESTAMP WHERE id=$4`), newName, newEmail, user.DisplayName, userID); err != nil {
				return err
			}
			if st, tracked := states[userID]; tracked {
				// Found again. Only an account that a synchronization disabled comes back by itself.
				reEnabled := false
				if st.DisabledBySync {
					result, uerr := tx.ExecContext(ctx, s.query(`UPDATE users SET active=true,updated_at=CURRENT_TIMESTAMP WHERE id=$1 AND active=false`), userID)
					if uerr != nil {
						return uerr
					}
					if n, _ := result.RowsAffected(); n == 1 {
						reEnabled = true
						restored++
					}
				}
				if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM ldap_user_states WHERE source_id=$1 AND user_id=$2`), sourceID, userID); err != nil {
					return err
				}
				if st.MissingSince != nil {
					events = append(events, ldapSyncEvent{"ldap_source.user_restored", map[string]any{"source_id": sourceID, "user_id": userID, "username": username, "account_enabled": reEnabled}})
				}
			}
		}
		if key != "" {
			if err = s.saveLDAPUserKey(ctx, tx, sourceID, userID, key); err != nil {
				return err
			}
		}
		if err = s.storeDirectoryAttributes(ctx, tx, userID, user); err != nil {
			return err
		}
		userByMember[dn], userByMember[strings.ToLower(username)] = userID, userID
	}

	if withoutKey > 0 {
		events = append(events, ldapSyncEvent{"ldap_source.identity_missing", map[string]any{"source_id": sourceID, "entries": withoutKey, "identity": identityMode}})
	}

	// Users the directory no longer returns.
	type gone struct{ dn, id string }
	var goneUsers []gone
	for dn, userID := range userLinks {
		if !seenUsers[dn] {
			goneUsers = append(goneUsers, gone{dn, userID})
		}
	}
	sort.Slice(goneUsers, func(i, j int) bool { return goneUsers[i].dn < goneUsers[j].dn })
	held := ldapGuardTrips(len(goneUsers), linkedBefore, len(snapshot.Users), options.GuardPercent)
	disabled, kept := 0, 0
	now := time.Now().UTC()
	for _, g := range goneUsers {
		var username, display, email string
		var active, admin bool
		if err = tx.QueryRowContext(ctx, s.query(`SELECT username,display_name,email,active,is_admin FROM users WHERE id=$1`), g.id).Scan(&username, &display, &email, &active, &admin); err != nil {
			return err
		}
		st, tracked := states[g.id]
		listed := tracked && st.MissingSince != nil
		since := now
		if listed {
			since = *st.MissingSince
		}
		reason := st.Reason
		if reason == "" {
			reason = reasons[g.dn]
		}
		if reason == "" {
			reason = "not returned by the directory search"
		}
		disabledBySync := tracked && st.DisabledBySync
		action := "already_disabled"
		if active {
			canDisable := options.DeactivateMissing && !held
			lastAdmin := false
			if canDisable && admin {
				if n, cerr := s.activeAdminCount(ctx, tx, g.id); cerr != nil {
					return cerr
				} else if n == 0 {
					canDisable, lastAdmin = false, true
				}
			}
			switch {
			case canDisable:
				if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET active=false,updated_at=CURRENT_TIMESTAMP WHERE id=$1`), g.id); err != nil {
					return err
				}
				if err = s.revokeUserCredentials(ctx, tx, g.id); err != nil {
					return err
				}
				disabledBySync, action = true, "disabled"
				disabled++
			case held:
				action = "held_back"
				kept++
			case lastAdmin:
				action = "kept_active_last_administrator"
				kept++
			default:
				action = "kept_active"
				kept++
			}
		}
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO ldap_user_states(source_id,user_id,external_dn,username,display_name,email,missing_since,disabled_by_sync,dismissed,reason) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
            ON CONFLICT(source_id,user_id) DO UPDATE SET external_dn=excluded.external_dn,username=excluded.username,display_name=excluded.display_name,email=excluded.email,missing_since=excluded.missing_since,disabled_by_sync=excluded.disabled_by_sync,dismissed=excluded.dismissed,reason=excluded.reason`),
			sourceID, g.id, g.dn, username, display, email, since, disabledBySync, tracked && st.Dismissed, reason); err != nil {
			return err
		}
		if !listed || action == "disabled" {
			events = append(events, ldapSyncEvent{"ldap_source.user_missing", map[string]any{"source_id": sourceID, "user_id": g.id, "username": username, "dn": g.dn, "reason": reason, "action": action}})
		}
	}

	// Remember a held-back synchronization until one passes the check again, so it can be seen and acted on.
	if held || options.GuardAt != nil {
		note, at := "", any(nil)
		if held {
			note = fmt.Sprintf("%d of %d users (%d%%) were missing from the directory, so none were disabled. Check the source's filter, base DN and bind account, then disable them here if they really are gone.", len(goneUsers), linkedBefore, len(goneUsers)*100/linkedBefore)
			at = now
		}
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO ldap_source_sync_options(source_id,guard_note,guard_at) VALUES($1,$2,$3) ON CONFLICT(source_id) DO UPDATE SET guard_note=excluded.guard_note,guard_at=excluded.guard_at`), sourceID, note, at); err != nil {
			return err
		}
		if held {
			events = append(events, ldapSyncEvent{"ldap_source.sync_held_back", map[string]any{"source_id": sourceID, "missing": len(goneUsers), "linked": linkedBefore, "guard_percent": options.GuardPercent}})
		}
	}
	groupIDByDN := map[string]string{}
	for _, group := range snapshot.Groups {
		dn, name := strings.ToLower(strings.TrimSpace(group.DN)), strings.TrimSpace(group.Name)
		groupID := groupLinks[dn]
		if groupID == "" {
			var count int
			if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE lower(name)=lower($1)`), name).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				return fmt.Errorf("cannot import LDAP group %q because a local group already exists", name)
			}
			groupID, err = randomUUID()
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO groups(id,name) VALUES($1,$2)`), groupID, name); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO group_profiles(group_id,description) VALUES($1,$2)`), groupID, "Synchronized from external LDAP"); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO external_ldap_groups(source_id,external_dn,group_id) VALUES($1,$2,$3)`), sourceID, dn, groupID); err != nil {
				return err
			}
		} else {
			var clash int
			if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE lower(name)=lower($1) AND id<>$2`), name, groupID).Scan(&clash); err != nil {
				return err
			}
			if clash > 0 {
				events = append(events, ldapSyncEvent{"ldap_source.rename_refused", map[string]any{"source_id": sourceID, "group_id": groupID, "to": name}})
			} else if _, err = tx.ExecContext(ctx, s.query(`UPDATE groups SET name=$1 WHERE id=$2`), name, groupID); err != nil {
				return err
			}
		}
		groupIDByDN[dn] = groupID
	}
	managedGroups := map[string]bool{}
	for _, groupID := range groupLinks {
		managedGroups[groupID] = true
	}
	for _, groupID := range groupIDByDN {
		managedGroups[groupID] = true
	}
	heldGroups := map[string]bool{}
	// An unattended run (no actor) changes a group that carries rights only while an administrator's run approved the
	// group with those rights; an administrator's run records that approval (LD-9).
	unattended := !adminInitiated && !delegateInitiated
	if adminInitiated {
		for groupID := range managedGroups {
			if err = s.approveSyncedGroup(ctx, tx, sourceID, groupID, actorID); err != nil {
				return err
			}
		}
	}
	// A run started by a delegated user also holds back every group that carries a role: the delegate may not hand out
	// rights through the directory that they could not grant themselves.
	if !adminInitiated {
		for groupID := range managedGroups {
			var n int
			if err = tx.QueryRowContext(ctx, s.query(`WITH RECURSIVE up(id) AS (SELECT $1 UNION SELECT p.parent_group_id FROM group_parents p JOIN up ON p.child_group_id=up.id) SELECT COUNT(*) FROM up JOIN admin_groups a ON a.group_id=up.id`), groupID).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				heldGroups[groupID] = true
				events = append(events, ldapSyncEvent{"ldap_source.admin_group_held", map[string]any{"source_id": sourceID, "group_id": groupID}})
			} else if delegateInitiated {
				if carries, cerr := groupCarriesRole(ctx, s, tx, groupID); cerr != nil {
					return cerr
				} else if carries {
					heldGroups[groupID] = true
					events = append(events, ldapSyncEvent{"ldap_source.admin_group_held", map[string]any{"source_id": sourceID, "group_id": groupID, "reason": "carries roles"}})
				}
			}
			if !heldGroups[groupID] && unattended {
				if approved, aerr := s.syncGroupApproved(ctx, tx, sourceID, groupID); aerr != nil {
					return aerr
				} else if !approved {
					heldGroups[groupID] = true
					events = append(events, ldapSyncEvent{"ldap_source.admin_group_held", map[string]any{"source_id": sourceID, "group_id": groupID, "reason": "rights not approved by an administrator's run"}})
				}
			}
		}
	}
	for groupID := range managedGroups {
		if heldGroups[groupID] {
			continue
		}
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM group_memberships WHERE group_id=$1`), groupID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM group_parents WHERE parent_group_id=$1`), groupID); err != nil {
			return err
		}
	}
	for _, group := range snapshot.Groups {
		groupID := groupIDByDN[strings.ToLower(strings.TrimSpace(group.DN))]
		if heldGroups[groupID] {
			continue
		}
		for _, member := range group.Members {
			memberKey := strings.ToLower(strings.TrimSpace(member))
			if childID := groupIDByDN[memberKey]; childID != "" {
				if childID == groupID {
					continue
				} // self-membership placeholder
				if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO group_parents(parent_group_id,child_group_id) VALUES($1,$2) ON CONFLICT DO NOTHING`), groupID, childID); err != nil {
					return err
				}
				continue
			}
			userID := userByMember[memberKey]
			if userID == "" {
				continue
			}
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO group_memberships(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING`), userID, groupID); err != nil {
				return err
			}
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	for _, event := range events {
		_ = s.Audit(ctx, actorID, event.name, remote, event.payload)
	}
	return s.Audit(ctx, actorID, "ldap_source.synchronized", remote, map[string]any{"source_id": sourceID, "users": len(snapshot.Users), "groups": len(snapshot.Groups), "disabled": disabled, "kept_active": kept, "re_enabled": restored, "moved": moved, "held_back": held})
}

// validateLDAPGroupGraph rejects genuine nesting cycles (A in B in A), which
// have no sensible meaning for inherited permissions, and names the whole loop.
// A group listing itself is ignored instead: LDAP groupOfNames requires at least
// one member, so directories (and NativeSSO's own LDAP server) routinely put a
// group's own DN in an otherwise empty group as a placeholder.
func validateLDAPGroupGraph(groups []domain.ExternalLDAPGroup, known map[string]bool) error {
	edges := map[string][]string{}
	for _, group := range groups {
		parent := strings.ToLower(strings.TrimSpace(group.DN))
		for _, member := range group.Members {
			child := strings.ToLower(strings.TrimSpace(member))
			if known[child] && child != parent {
				edges[parent] = append(edges[parent], child)
			}
		}
	}
	state := map[string]uint8{}
	var path []string
	var visit func(string) error
	visit = func(node string) error {
		if state[node] == 1 {
			loop := []string{}
			for i, p := range path {
				if p == node {
					loop = append(loop, path[i:]...)
					break
				}
			}
			return fmt.Errorf("LDAP group nesting contains a cycle: %s -> %s (remove one of these memberships in the directory)", strings.Join(loop, " -> "), node)
		}
		if state[node] == 2 {
			return nil
		}
		state[node] = 1
		path = append(path, node)
		for _, child := range edges[node] {
			if err := visit(child); err != nil {
				return err
			}
		}
		path = path[:len(path)-1]
		state[node] = 2
		return nil
	}
	nodes := make([]string, 0, len(known))
	for node := range known {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes) // deterministic message
	for _, node := range nodes {
		if err := visit(node); err != nil {
			return err
		}
	}
	return nil
}

func linkedIDs(ctx context.Context, tx *sql.Tx, statement, sourceID string) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, statement, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]string{}
	for rows.Next() {
		var dn, id string
		if err = rows.Scan(&dn, &id); err != nil {
			return nil, err
		}
		result[strings.ToLower(dn)] = id
	}
	return result, rows.Err()
}

func (s *Store) LDAPSource(ctx context.Context, id string) (domain.LDAPSource, error) {
	var source domain.LDAPSource
	var nextSync, lastSync sql.NullTime
	err := s.db.QueryRowContext(ctx, s.query(`SELECT s.id,s.name,s.url,s.start_tls,s.base_dn,s.user_base_dn,s.group_base_dn,s.user_filter,s.group_filter,s.username_attr,s.email_attr,s.display_name_attr,s.group_name_attr,s.group_member_attr,s.bind_dn,s.bind_password,s.ca_pem,s.active,s.last_status,s.last_user_count,s.last_group_count,s.created_at,COALESCE(sc.interval_minutes,0),sc.next_sync_at,sc.last_sync_at,COALESCE(wb.profile,false),COALESCE(wb.password_mode,'') FROM ldap_sources s LEFT JOIN ldap_source_schedules sc ON sc.source_id=s.id LEFT JOIN ldap_source_writeback wb ON wb.source_id=s.id WHERE s.id=$1`), id).
		Scan(&source.ID, &source.Name, &source.URL, &source.StartTLS, &source.BaseDN, &source.UserBaseDN, &source.GroupBaseDN, &source.UserFilter, &source.GroupFilter, &source.UsernameAttr, &source.EmailAttr, &source.DisplayNameAttr, &source.GroupNameAttr, &source.GroupMemberAttr, &source.BindDN, &source.BindPassword, &source.CAPEM, &source.Active, &source.LastStatus, &source.LastUserCount, &source.LastGroupCount, &source.CreatedAt, &source.SyncIntervalMinutes, &nextSync, &lastSync, &source.WriteProfile, &source.PasswordWrite)
	if nextSync.Valid {
		value := nextSync.Time
		source.NextSyncAt = &value
	}
	if lastSync.Valid {
		value := lastSync.Time
		source.LastSyncAt = &value
	}
	if err != nil {
		return source, err
	}
	if source.BindPassword, err = s.openSecret("LDAP bind:"+source.ID, source.BindPassword); err != nil {
		return domain.LDAPSource{}, err
	}
	if err = s.loadLDAPProvisioning(ctx, &source); err != nil {
		return source, err
	}
	return source, s.loadLDAPSyncOptions(ctx, &source)
}

func (s *Store) ExternalLDAPSourceForUser(ctx context.Context, userID string) (domain.LDAPSource, error) {
	var source domain.LDAPSource
	err := s.db.QueryRowContext(ctx, s.query(`SELECT s.id,s.name,s.url,s.start_tls,s.base_dn,s.user_base_dn,s.group_base_dn,s.user_filter,s.group_filter,s.username_attr,s.email_attr,s.display_name_attr,s.group_name_attr,s.group_member_attr,s.bind_dn,s.bind_password,s.ca_pem,s.active,s.last_status,s.last_user_count,s.last_group_count,s.created_at,COALESCE(wb.profile,false),COALESCE(wb.password_mode,'') FROM ldap_sources s JOIN external_ldap_users e ON e.source_id=s.id LEFT JOIN ldap_source_writeback wb ON wb.source_id=s.id WHERE e.user_id=$1`), userID).
		Scan(&source.ID, &source.Name, &source.URL, &source.StartTLS, &source.BaseDN, &source.UserBaseDN, &source.GroupBaseDN, &source.UserFilter, &source.GroupFilter, &source.UsernameAttr, &source.EmailAttr, &source.DisplayNameAttr, &source.GroupNameAttr, &source.GroupMemberAttr, &source.BindDN, &source.BindPassword, &source.CAPEM, &source.Active, &source.LastStatus, &source.LastUserCount, &source.LastGroupCount, &source.CreatedAt, &source.WriteProfile, &source.PasswordWrite)
	if err != nil {
		return source, err
	}
	if source.BindPassword, err = s.openSecret("LDAP bind:"+source.ID, source.BindPassword); err != nil {
		return domain.LDAPSource{}, err
	}
	if err = s.loadLDAPProvisioning(ctx, &source); err != nil {
		return source, err
	}
	return source, s.loadLDAPSyncOptions(ctx, &source)
}

// ExternalLDAPSourceForGroup returns the directory a group is synchronized
// from and the group's DN there. sql.ErrNoRows means the group is local.
func (s *Store) ExternalLDAPSourceForGroup(ctx context.Context, groupID string) (domain.LDAPSource, string, error) {
	var sourceID, dn string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT source_id,external_dn FROM external_ldap_groups WHERE group_id=$1`), groupID).Scan(&sourceID, &dn); err != nil {
		return domain.LDAPSource{}, "", err
	}
	source, err := s.LDAPSource(ctx, sourceID)
	return source, dn, err
}

func (s *Store) CreateLDAPSource(ctx context.Context, actorID string, source domain.LDAPSource, remote string) (domain.LDAPSource, error) {
	id, err := randomUUID()
	if err != nil {
		return domain.LDAPSource{}, err
	}
	source.ID, source.Active = id, true
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.LDAPSource{}, err
	}
	defer tx.Rollback()
	stored, err := s.sealSecret("LDAP bind:"+source.ID, source.BindPassword)
	if err != nil {
		return domain.LDAPSource{}, err
	}
	_, err = tx.ExecContext(ctx, s.query(`INSERT INTO ldap_sources(id,name,url,start_tls,base_dn,user_base_dn,group_base_dn,user_filter,group_filter,username_attr,email_attr,display_name_attr,group_name_attr,group_member_attr,bind_dn,bind_password,ca_pem) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`), source.ID, source.Name, source.URL, source.StartTLS, source.BaseDN, source.UserBaseDN, source.GroupBaseDN, source.UserFilter, source.GroupFilter, source.UsernameAttr, source.EmailAttr, source.DisplayNameAttr, source.GroupNameAttr, source.GroupMemberAttr, source.BindDN, stored, source.CAPEM)
	if err != nil {
		return domain.LDAPSource{}, err
	}
	var next any
	if source.SyncIntervalMinutes > 0 {
		value := time.Now().UTC()
		next = value
		source.NextSyncAt = &value
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO ldap_source_schedules(source_id,interval_minutes,next_sync_at) VALUES($1,$2,$3)`), id, source.SyncIntervalMinutes, next); err != nil {
		return domain.LDAPSource{}, err
	}
	if err = s.saveLDAPWriteback(ctx, tx, source); err != nil {
		return domain.LDAPSource{}, err
	}
	if err = tx.Commit(); err != nil {
		return domain.LDAPSource{}, err
	}
	_ = s.Audit(ctx, actorID, "ldap_source.created", remote, map[string]any{"source_id": id, "name": source.Name, "url": source.URL, "write_profile": source.WriteProfile, "password_write": source.PasswordWrite, "write_groups": source.WriteGroups, "create_users": source.Provision.CreateUsers, "create_groups": source.Provision.CreateGroups, "import_attributes": source.ImportAttributes, "protected_dns": source.ProtectedDNs, "protected_groups": source.ProtectedGroups})
	return source, nil
}

func (s *Store) UpdateLDAPSource(ctx context.Context, actorID string, source domain.LDAPSource, remote string) error {
	// A source decides who may sign in as the accounts linked to it. Retargeting it (another server, base DN, filter,
	// name attribute, bind identity, TLS or CA) while an administrator is linked would let the editor sign in as that
	// administrator through a directory they control, so only an administrator may do it.
	if existing, err := s.LDAPSource(ctx, source.ID); err == nil {
		retargeted := !strings.EqualFold(strings.TrimSpace(existing.URL), strings.TrimSpace(source.URL)) || existing.StartTLS != source.StartTLS || existing.CAPEM != source.CAPEM ||
			existing.BaseDN != source.BaseDN || existing.UserBaseDN != source.UserBaseDN || existing.UserFilter != source.UserFilter ||
			existing.UsernameAttr != source.UsernameAttr || existing.BindDN != source.BindDN ||
			existing.EmailAttr != source.EmailAttr || existing.GroupFilter != source.GroupFilter || existing.GroupBaseDN != source.GroupBaseDN ||
			existing.GroupMemberAttr != source.GroupMemberAttr || existing.GroupNameAttr != source.GroupNameAttr ||
			identityChanged(existing, source)
		if retargeted {
			if err = s.requireCoversSourceUsers(ctx, "external_ldap_users", source.ID); err != nil {
				return fmt.Errorf("accounts signed in through this source hold rights you do not: only someone holding those rights may change where it points: %w", err)
			}
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stored, err := s.sealSecret("LDAP bind:"+source.ID, source.BindPassword)
	if err != nil {
		return err
	}
	statement := `UPDATE ldap_sources SET name=$1,url=$2,start_tls=$3,base_dn=$4,user_base_dn=$5,group_base_dn=$6,user_filter=$7,group_filter=$8,username_attr=$9,email_attr=$10,display_name_attr=$11,group_name_attr=$12,group_member_attr=$13,bind_dn=$14,bind_password=$15,ca_pem=$16,active=$17,last_status=$18 WHERE id=$19`
	result, err := tx.ExecContext(ctx, s.query(statement), source.Name, source.URL, source.StartTLS, source.BaseDN, source.UserBaseDN, source.GroupBaseDN, source.UserFilter, source.GroupFilter, source.UsernameAttr, source.EmailAttr, source.DisplayNameAttr, source.GroupNameAttr, source.GroupMemberAttr, source.BindDN, stored, source.CAPEM, source.Active, "configuration changed; verification required", source.ID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("LDAP source not found")
	}
	var next any
	if source.SyncIntervalMinutes > 0 {
		next = time.Now().UTC()
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO ldap_source_schedules(source_id,interval_minutes,next_sync_at,lease_owner,lease_until,updated_at) VALUES($1,$2,$3,'',NULL,CURRENT_TIMESTAMP) ON CONFLICT(source_id) DO UPDATE SET interval_minutes=$2,next_sync_at=$3,lease_owner='',lease_until=NULL,updated_at=CURRENT_TIMESTAMP`), source.ID, source.SyncIntervalMinutes, next); err != nil {
		return err
	}
	if err = s.saveLDAPWriteback(ctx, tx, source); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "ldap_source.updated", remote, map[string]any{"source_id": source.ID, "name": source.Name, "url": source.URL, "write_profile": source.WriteProfile, "password_write": source.PasswordWrite, "write_groups": source.WriteGroups, "create_users": source.Provision.CreateUsers, "create_groups": source.Provision.CreateGroups, "import_attributes": source.ImportAttributes, "protected_dns": source.ProtectedDNs, "protected_groups": source.ProtectedGroups})
}

// saveLDAPWriteback stores which changes are written back to the source's directory.
func (s *Store) saveLDAPWriteback(ctx context.Context, tx *sql.Tx, source domain.LDAPSource) error {
	if err := s.saveLDAPIdentity(ctx, tx, source); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO ldap_source_writeback(source_id,profile,password_mode) VALUES($1,$2,$3) ON CONFLICT(source_id) DO UPDATE SET profile=$2,password_mode=$3`), source.ID, source.WriteProfile, source.PasswordWrite); err != nil {
		return err
	}
	if err := s.saveLDAPImportAttributes(ctx, tx, source); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO ldap_source_protection(source_id,protected_dns,protected_groups) VALUES($1,$2,$3) ON CONFLICT(source_id) DO UPDATE SET protected_dns=$2,protected_groups=$3`), source.ID, strings.Join(source.ProtectedDNs, "\n"), strings.Join(source.ProtectedGroups, "\n")); err != nil {
		return err
	}
	return s.saveLDAPProvisioning(ctx, tx, source)
}

// saveLDAPProvisioning stores the group write-back switch and the options for
// creating users and groups in the directory.
func (s *Store) saveLDAPProvisioning(ctx context.Context, tx *sql.Tx, source domain.LDAPSource) error {
	p := source.Provision
	_, err := tx.ExecContext(ctx, s.query(`INSERT INTO ldap_source_provisioning(source_id,write_groups,create_users,create_groups,user_classes,user_rdn_attr,user_extra_attrs,group_kind,group_extra_classes,group_extra_attrs,home_template,login_shell,default_gid,first_id)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
        ON CONFLICT(source_id) DO UPDATE SET write_groups=$2,create_users=$3,create_groups=$4,user_classes=$5,user_rdn_attr=$6,user_extra_attrs=$7,group_kind=$8,group_extra_classes=$9,group_extra_attrs=$10,home_template=$11,login_shell=$12,default_gid=$13,first_id=$14`),
		source.ID, source.WriteGroups, p.CreateUsers, p.CreateGroups, p.UserClasses, p.UserRDNAttr, p.UserExtraAttrs, p.GroupKind, p.GroupExtraClasses, p.GroupExtraAttrs, p.HomeTemplate, p.LoginShell, p.DefaultGID, p.FirstID)
	return err
}

// loadLDAPProvisioning reads the group write-back switch and creation options;
// a source that never had them saved keeps the zero values.
func (s *Store) loadLDAPProvisioning(ctx context.Context, source *domain.LDAPSource) error {
	p := &source.Provision
	err := s.db.QueryRowContext(ctx, s.query(`SELECT write_groups,create_users,create_groups,user_classes,user_rdn_attr,user_extra_attrs,group_kind,group_extra_classes,group_extra_attrs,home_template,login_shell,default_gid,first_id FROM ldap_source_provisioning WHERE source_id=$1`), source.ID).
		Scan(&source.WriteGroups, &p.CreateUsers, &p.CreateGroups, &p.UserClasses, &p.UserRDNAttr, &p.UserExtraAttrs, &p.GroupKind, &p.GroupExtraClasses, &p.GroupExtraAttrs, &p.HomeTemplate, &p.LoginShell, &p.DefaultGID, &p.FirstID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err = s.loadLDAPImportAttributes(ctx, source); err != nil {
		return err
	}
	var dns, groups string
	err = s.db.QueryRowContext(ctx, s.query(`SELECT protected_dns,protected_groups FROM ldap_source_protection WHERE source_id=$1`), source.ID).Scan(&dns, &groups)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	source.ProtectedDNs, source.ProtectedGroups = splitLines(dns), splitLines(groups)
	mode, attr, err := s.ldapIdentity(ctx, s.db, source.ID)
	source.IdentityMode, source.IdentityAttr = mode, attr
	return err
}

func splitLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func (s *Store) RecordLDAPSourceInspection(ctx context.Context, actorID, sourceID string, users, groups int, status, remote string) error {
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE ldap_sources SET last_status=$1,last_user_count=$2,last_group_count=$3,last_checked_at=$4 WHERE id=$5`), status, users, groups, now, sourceID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("LDAP source not found")
	}
	return s.Audit(ctx, actorID, "ldap_source.inspected", remote, map[string]any{"source_id": sourceID, "users": users, "groups": groups, "status": status})
}

// authenticateLinkedLDAP binds as the directory entry the account is linked to (its stored DN), not as whichever
// entry currently carries the same username.
func (s *Store) authenticateLinkedLDAP(ctx context.Context, source domain.LDAPSource, userID, rawPassword string) bool {
	var dn string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT external_dn FROM external_ldap_users WHERE source_id=$1 AND user_id=$2`), source.ID, userID).Scan(&dn); err != nil {
		return false
	}
	return ldapsource.AuthenticateDN(source, dn, rawPassword) == nil
}

// identityMode normalises a source's way of identifying users: the empty value is the DN.
func identityModeOf(source domain.LDAPSource) string {
	if source.IdentityMode == "" {
		return domain.LDAPIdentityDN
	}
	return source.IdentityMode
}

// identityChanged reports whether the way a source matches entries to accounts changed. It changes which account
// an entry signs in as and is held to the same rule as pointing the source somewhere else.
func identityChanged(old, new domain.LDAPSource) bool {
	if identityModeOf(old) != identityModeOf(new) {
		return true
	}
	return identityModeOf(new) == domain.LDAPIdentityUUID && !strings.EqualFold(ldapsource.IdentityAttribute(old), ldapsource.IdentityAttribute(new))
}

// ldapIdentityKey is what identifies a directory user when the source matches by a key: the unique ID, or the login
// name, tagged with the mode so that a key of one kind is never taken for another. Empty when there is none.
func ldapIdentityKey(mode string, user domain.ExternalLDAPUser) string {
	switch mode {
	case domain.LDAPIdentityUUID:
		if id := strings.ToLower(strings.TrimSpace(user.UniqueID)); id != "" {
			return "uuid:" + id
		}
	case domain.LDAPIdentityLogin:
		if name := strings.ToLower(strings.TrimSpace(user.Username)); name != "" {
			return "login:" + name
		}
	}
	return ""
}

type identityQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// ldapIdentity returns how a source identifies its users; a source that never set it uses the DN.
func (s *Store) ldapIdentity(ctx context.Context, q identityQuerier, sourceID string) (mode, attr string, err error) {
	err = q.QueryRowContext(ctx, s.query(`SELECT mode,attr FROM ldap_source_identity WHERE source_id=$1`), sourceID).Scan(&mode, &attr)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.LDAPIdentityDN, "", nil
	}
	return mode, attr, err
}

func (s *Store) saveLDAPIdentity(ctx context.Context, tx *sql.Tx, source domain.LDAPSource) error {
	if err := ldapsource.ValidateIdentity(source); err != nil {
		return err
	}
	attr := ""
	if identityModeOf(source) == domain.LDAPIdentityUUID {
		attr = strings.TrimSpace(source.IdentityAttr)
	}
	_, err := tx.ExecContext(ctx, s.query(`INSERT INTO ldap_source_identity(source_id,mode,attr) VALUES($1,$2,$3) ON CONFLICT(source_id) DO UPDATE SET mode=$2,attr=$3`), source.ID, identityModeOf(source), attr)
	return err
}

// saveLDAPUserKey records the key of a linked user. No other account of the source keeps it.
func (s *Store) saveLDAPUserKey(ctx context.Context, tx *sql.Tx, sourceID, userID, key string) error {
	if _, err := tx.ExecContext(ctx, s.query(`DELETE FROM ldap_user_keys WHERE source_id=$1 AND external_key=$2 AND user_id<>$3`), sourceID, key, userID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, s.query(`INSERT INTO ldap_user_keys(source_id,user_id,external_key) VALUES($1,$2,$3) ON CONFLICT(source_id,user_id) DO UPDATE SET external_key=$3`), sourceID, userID, key)
	return err
}
