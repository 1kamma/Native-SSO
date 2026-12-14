package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"nativesso/internal/domain"
	"nativesso/internal/password"
)

// revokeUserCredentials ends browser sessions and OIDC tokens so a disabled
// user or a changed password takes effect immediately.
func (s *Store) revokeUserCredentials(ctx context.Context, tx *sql.Tx, userID string) error {
	for _, table := range []string{"sessions", "oidc_access_tokens", "oidc_refresh_tokens", "proxy_sessions"} {
		if _, err := tx.ExecContext(ctx, s.query(`DELETE FROM `+table+` WHERE user_id=$1`), userID); err != nil { return err }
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
	if !active && actorID == userID { return fmt.Errorf("you cannot disable your own account") }
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	var isAdmin bool
	if err = tx.QueryRowContext(ctx, s.query(`SELECT is_admin FROM users WHERE id=$1`), userID).Scan(&isAdmin); err != nil {
		if err == sql.ErrNoRows { return fmt.Errorf("user not found") }
		return err
	}
	if !active && isAdmin {
		n, err := s.activeAdminCount(ctx, tx, userID)
		if err != nil { return err }
		if n == 0 { return fmt.Errorf("the last active administrator cannot be disabled") }
	}
	if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET active=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2`), active, userID); err != nil { return err }
	if !active { if err = s.revokeUserCredentials(ctx, tx, userID); err != nil { return err } }
	if err = tx.Commit(); err != nil { return err }
	event := "user.disabled"
	if active { event = "user.enabled" }
	_ = s.Audit(ctx, actorID, event, remote, map[string]any{"user_id": userID})
	return nil
}

// SetUserPassword replaces a user's password and ends their sessions and tokens.
func (s *Store) SetUserPassword(ctx context.Context, actorID, userID, newPassword, remote string) error {
	hash, err := password.Hash(newPassword)
	if err != nil { return err }
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, s.query(`UPDATE users SET password_hash=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2`), hash, userID)
	if err != nil { return err }
	if n, _ := result.RowsAffected(); n != 1 { return fmt.Errorf("user not found") }
	if err = s.revokeUserCredentials(ctx, tx, userID); err != nil { return err }
	if err = tx.Commit(); err != nil { return err }
	_ = s.Audit(ctx, actorID, "user.password_reset", remote, map[string]any{"user_id": userID})
	return nil
}

// UserByUsername finds a user by case-insensitive username.
func (s *Store) UserByUsername(ctx context.Context, username string) (domain.User, error) {
	var user domain.User
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,username,email,display_name,is_admin,active,created_at FROM users WHERE lower(username)=lower($1)`), strings.TrimSpace(username)).
		Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt)
	if err == sql.ErrNoRows { return user, fmt.Errorf("user %q not found", username) }
	return user, err
}

// CreateAdminUser creates an administrator on an installation that is already
// initialized. It exists for the local command line, where the operator has
// database access, and is audited as such.
func (s *Store) CreateAdminUser(ctx context.Context, username, email, displayName, rawPassword string) error {
	username = strings.TrimSpace(username)
	if username == "" { return fmt.Errorf("username is required") }
	if displayName = strings.TrimSpace(displayName); displayName == "" { displayName = username }
	hash, err := password.Hash(rawPassword)
	if err != nil { return err }
	id, err := randomUUID()
	if err != nil { return err }
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash,is_admin) VALUES($1,$2,$3,$4,$5,true)`), id, username, email, displayName, hash); err != nil { return err }
	if _, err = tx.ExecContext(ctx, `UPDATE system_state SET initialized=true WHERE id=1`); err != nil { return err }
	if err = tx.Commit(); err != nil { return err }
	_ = s.Audit(ctx, id, "cli.admin_created", "", map[string]any{"username": username})
	return nil
}
