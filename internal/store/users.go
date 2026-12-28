package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
	"nativesso/internal/password"
)

// revokeUserCredentials ends browser sessions and OIDC tokens so a disabled
// user or a changed password takes effect immediately.
func (s *Store) revokeUserCredentials(ctx context.Context, tx *sql.Tx, userID string) error {
	// A pending password-reset link goes too: after a disable or a password change it must not still work for
	// whoever received it earlier.
	for _, table := range []string{"sessions", "oidc_access_tokens", "oidc_refresh_tokens", "proxy_sessions", "user_api_tokens", "password_reset_tokens",
		// Half-finished sign-ins: a phished password plus a pending challenge must not outlive a password change.
		"mfa_login_challenges", "passkey_challenges", "radius_source_challenges", "oidc_authorization_codes", "proxy_logins"} {
		if _, err := tx.ExecContext(ctx, s.query(`DELETE FROM `+table+` WHERE user_id=$1`), userID); err != nil {
			return err
		}
	}
	return nil
}

// activeAdminCount counts enabled administrators other than excludeID.
func (s *Store) activeAdminCount(ctx context.Context, tx *sql.Tx, excludeID string) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE is_admin=true AND active=true AND id<>$1`), excludeID).Scan(&n)
	return n, err
}

// SetUserActive enables or disables a user. Disabling ends all of the user's
// sessions and tokens. The last active administrator cannot be disabled, and
// actors cannot disable themselves.
func (s *Store) SetUserActive(ctx context.Context, actorID, userID string, active bool, remote string) error {
	if err := s.requireAffectsUser(ctx, userID); err != nil {
		return err
	}
	if !active && actorID == userID {
		return fmt.Errorf("you cannot disable your own account")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var isAdmin bool
	if err = tx.QueryRowContext(ctx, s.query(`SELECT is_admin FROM users WHERE id=$1`), userID).Scan(&isAdmin); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("user not found")
		}
		return err
	}
	if !active && isAdmin {
		n, err := s.activeAdminCount(ctx, tx, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("the last active administrator cannot be disabled")
		}
	}
	if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET active=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2`), active, userID); err != nil {
		return err
	}
	if !active {
		if err = s.revokeUserCredentials(ctx, tx, userID); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	event := "user.disabled"
	if active {
		event = "user.enabled"
	}
	_ = s.Audit(ctx, actorID, event, remote, map[string]any{"user_id": userID})
	return nil
}

// SetUserPassword replaces a user's password and ends their sessions and tokens.
// A user synchronized from an LDAP source signs in against that directory, so
// a local hash would never be checked: the password is written to the
// directory when the source enables password write-back, and refused otherwise.
func (s *Store) SetUserPassword(ctx context.Context, actorID, userID, newPassword, remote string) error {
	if err := s.requireAffectsUser(ctx, userID); err != nil {
		return err
	}
	source, err := s.ExternalLDAPSourceForUser(ctx, userID)
	if err == nil {
		return s.setLDAPUserPassword(ctx, actorID, userID, source, newPassword, remote)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	hash, err := password.Hash(newPassword)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, s.query(`UPDATE users SET password_hash=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2`), hash, userID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("user not found")
	}
	if err = s.revokeUserCredentials(ctx, tx, userID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_ = s.Audit(ctx, actorID, "user.password_reset", remote, map[string]any{"user_id": userID})
	return nil
}

func (s *Store) setLDAPUserPassword(ctx context.Context, actorID, userID string, source domain.LDAPSource, newPassword, remote string) error {
	if source.PasswordWrite == "" {
		return fmt.Errorf("this user's password is managed by LDAP source %q: change it in the directory, or enable password write-back on the source", source.Name)
	}
	if !source.Active {
		return fmt.Errorf("LDAP source %q is disabled", source.Name)
	}
	if len(newPassword) < 12 {
		return fmt.Errorf("password must be at least 12 characters")
	}
	var username string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT username FROM users WHERE id=$1`), userID).Scan(&username); err != nil {
		return fmt.Errorf("user not found")
	}
	if err := ldapsource.SetPassword(source, username, newPassword); err != nil {
		return fmt.Errorf("LDAP source %q did not accept the password: %w", source.Name, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.revokeUserCredentials(ctx, tx, userID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_ = s.Audit(ctx, actorID, "user.password_reset", remote, map[string]any{"user_id": userID, "ldap_source_id": source.ID})
	return nil
}

// UpdateUserProfile changes a user's email and display name. For a user
// synchronized from an LDAP source the change is first written to the
// directory, which requires profile write-back on the source; without it the
// next synchronization would silently undo the edit, so it is refused. Users
// provisioned by a SCIM source are refused for the same reason.
func (s *Store) UpdateUserProfile(ctx context.Context, actorID, userID, email, displayName, remote string) error {
	if err := s.requireAffectsUser(ctx, userID); err != nil {
		return err
	}
	email, displayName = strings.TrimSpace(email), strings.TrimSpace(displayName)
	if displayName == "" {
		return fmt.Errorf("display name is required")
	}
	if email != "" {
		if address, err := mail.ParseAddress(email); err != nil || address.Address != email {
			return fmt.Errorf("email address is not valid")
		}
	}
	var username, oldEmail, oldDisplay string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT username,email,display_name FROM users WHERE id=$1`), userID).Scan(&username, &oldEmail, &oldDisplay); err != nil {
		return fmt.Errorf("user not found")
	}
	if email == oldEmail && displayName == oldDisplay {
		return nil
	}
	if email != oldEmail {
		// two accounts must never share an address: applications that identify people by email would confuse them
		if taken, takenErr := emailTakenByOther(ctx, s.db, s, email, userID); takenErr != nil {
			return takenErr
		} else if taken {
			return fmt.Errorf("that email address is already used by another account")
		}
	}
	var scimLinks int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM external_scim_users WHERE user_id=$1`), userID).Scan(&scimLinks); err != nil {
		return err
	}
	if scimLinks > 0 {
		return fmt.Errorf("this user is provisioned by a SCIM source: change the profile there")
	}
	payload := map[string]any{"user_id": userID}
	source, err := s.ExternalLDAPSourceForUser(ctx, userID)
	switch {
	case err == nil:
		if !source.WriteProfile {
			return fmt.Errorf("this user is managed by LDAP source %q: change the profile in the directory, or enable profile write-back on the source", source.Name)
		}
		if !source.Active {
			return fmt.Errorf("LDAP source %q is disabled", source.Name)
		}
		var change ldapsource.ProfileChange
		if email != oldEmail {
			change.Email = &email
		}
		if displayName != oldDisplay {
			change.DisplayName = &displayName
		}
		if err = ldapsource.UpdateProfile(source, username, change); err != nil {
			return fmt.Errorf("LDAP source %q did not accept the change: %w", source.Name, err)
		}
		payload["ldap_source_id"] = source.ID
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`UPDATE users SET email=$1,display_name=$2,updated_at=CURRENT_TIMESTAMP WHERE id=$3`), email, displayName, userID); err != nil {
		return err
	}
	if email != oldEmail {
		payload["email"] = email
		// A reset link sent to the old address must not work once the address has changed.
		_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM password_reset_tokens WHERE user_id=$1`), userID)
	}
	if displayName != oldDisplay {
		payload["display_name"] = displayName
	}
	_ = s.Audit(ctx, actorID, "user.profile_updated", remote, payload)
	return nil
}

// UpdateOwnDisplayName lets a user change only their own display name. The email
// is deliberately untouched: it is used for recovery and account linking, so
// only an administrator may change it. The current email is read here, not
// taken from the session, so a concurrent administrator edit is not undone.
func (s *Store) UpdateOwnDisplayName(ctx context.Context, userID, displayName, remote string) error {
	var email string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT email FROM users WHERE id=$1`), userID).Scan(&email); err != nil {
		return fmt.Errorf("user not found")
	}
	return s.UpdateUserProfile(ctx, userID, userID, email, displayName, remote)
}

// ChangeOwnPassword lets a user replace their own password after proving the
// current one (and the second factor, when enrolled). It goes through
// SetUserPassword, so a user synchronized from an LDAP source has the new
// password written to the directory when the source allows it, and is told so
// when it does not. All sessions and tokens end, including this one.
func (s *Store) ChangeOwnPassword(ctx context.Context, userID, current, secondFactor, newPassword, remote string) error {
	var username string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT username FROM users WHERE id=$1`), userID).Scan(&username); err != nil {
		return fmt.Errorf("user not found")
	}
	user, err := s.Authenticate(ctx, username, current)
	if err != nil || user.ID != userID {
		return fmt.Errorf("your current password was not accepted")
	}
	status, err := s.MFAStatus(ctx, userID)
	if err != nil {
		return err
	}
	if status.Enabled {
		if err = s.VerifySecondFactor(ctx, userID, strings.TrimSpace(secondFactor)); err != nil {
			return fmt.Errorf("your authenticator or recovery code was not accepted")
		}
	}
	if current == newPassword {
		return fmt.Errorf("the new password must differ from the current one")
	}
	return s.SetUserPassword(ctx, userID, userID, newPassword, remote)
}

// UserByUsername finds a user by case-insensitive username.
func (s *Store) UserByUsername(ctx context.Context, username string) (domain.User, error) {
	var user domain.User
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,username,email,display_name,is_admin,active,created_at FROM users WHERE lower(username)=lower($1)`), strings.TrimSpace(username)).
		Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt)
	if err == sql.ErrNoRows {
		return user, fmt.Errorf("user %q not found", username)
	}
	return user, err
}

// CreateAdminUser creates an administrator on an installation that is already
// initialized. It exists for the local command line, where the operator has
// database access, and is audited as such.
func (s *Store) CreateAdminUser(ctx context.Context, username, email, displayName, rawPassword string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return fmt.Errorf("username is required")
	}
	if displayName = strings.TrimSpace(displayName); displayName == "" {
		displayName = username
	}
	hash, err := password.Hash(rawPassword)
	if err != nil {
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
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash,is_admin) VALUES($1,$2,$3,$4,$5,true)`), id, username, email, displayName, hash); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE system_state SET initialized=true WHERE id=1`); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_ = s.Audit(ctx, id, "cli.admin_created", "", map[string]any{"username": username})
	return nil
}

// IsEffectiveAdmin reports whether a user is an administrator, either through
// the administrator flag or through membership (direct or nested) of a group
// designated as administrators.
func (s *Store) IsEffectiveAdmin(ctx context.Context, userID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.query(effectiveGroupsCTE+`SELECT (SELECT COUNT(*) FROM users WHERE id=$1 AND is_admin=true)+(SELECT COUNT(*) FROM effective_groups eg JOIN admin_groups ag ON ag.group_id=eg.id)`), userID).Scan(&n)
	return n > 0, err
}

// GroupGrantsAdmin reports whether adding someone to the group would make them
// an administrator: the group is designated, or is nested inside one that is.
func (s *Store) GroupGrantsAdmin(ctx context.Context, groupID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.query(`WITH RECURSIVE up(id) AS (SELECT $1 UNION SELECT p.parent_group_id FROM group_parents p JOIN up ON p.child_group_id=up.id) SELECT COUNT(*) FROM up JOIN admin_groups a ON a.group_id=up.id`), groupID).Scan(&n)
	return n > 0, err
}

// SetUserAdmin grants or removes the administrator flag. Only administrators may
// do it (the caller checks that), and at least one active flagged administrator
// must remain so the system can always be recovered.
func (s *Store) SetUserAdmin(ctx context.Context, actorID, userID string, admin bool, remote string) error {
	if err := s.requireAdminActor(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current, active bool
	if err = tx.QueryRowContext(ctx, s.query(`SELECT is_admin,active FROM users WHERE id=$1`), userID).Scan(&current, &active); err != nil {
		return fmt.Errorf("user not found")
	}
	if current == admin {
		return nil
	}
	if admin && !active {
		return fmt.Errorf("a disabled user cannot be made an administrator")
	}
	if !admin {
		n, err := s.activeAdminCount(ctx, tx, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("the last active administrator cannot be demoted")
		}
	}
	if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET is_admin=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2`), admin, userID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	event := "user.admin_granted"
	if !admin {
		event = "user.admin_revoked"
		if err = s.revokeUserAPITokens(ctx, userID); err != nil {
			return err
		}
	}
	return s.Audit(ctx, actorID, event, remote, map[string]any{"user_id": userID})
}

// SetGroupAdmin designates a group as administrators (or revokes that). Members
// of the group and of its child groups are then administrators.
func (s *Store) SetGroupAdmin(ctx context.Context, actorID, groupID string, admin bool, remote string) error {
	if err := s.requireAdminActor(ctx); err != nil {
		return err
	}
	var n int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE id=$1`), groupID).Scan(&n); err != nil || n == 0 {
		return fmt.Errorf("group not found")
	}
	if admin {
		if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO admin_groups(group_id,granted_by) VALUES($1,$2) ON CONFLICT DO NOTHING`), groupID, actorID); err != nil {
			return err
		}
	} else if _, err := s.db.ExecContext(ctx, s.query(`DELETE FROM admin_groups WHERE group_id=$1`), groupID); err != nil {
		return err
	}
	event := "group.admin_granted"
	if !admin {
		event = "group.admin_revoked"
		if err := s.revokeGroupAPITokens(ctx, groupID); err != nil {
			return err
		}
	}
	return s.Audit(ctx, actorID, event, remote, map[string]any{"group_id": groupID})
}
