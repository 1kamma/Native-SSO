package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/password"
)

const (
	passwordResetLifetime = 30 * time.Minute
	passwordResetCooldown = 2 * time.Minute
)

// RequestPasswordReset emails a single-use reset link when identifier (a
// username or email address) names an active local account with an email
// address. It returns nil in every such case, found or not, so callers cannot
// reveal which accounts exist. Directory-synchronized, SCIM-managed and RADIUS-linked users
// are skipped: their passwords belong to the external system. Requests inside
// the cooldown are ignored, which also bounds mail volume per account.
func (s *Store) RequestPasswordReset(ctx context.Context, identifier, baseURL, remote string) error {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" || len(identifier) > 320 {
		return nil
	}
	const local = `active=true AND email<>'' AND NOT EXISTS (SELECT 1 FROM external_ldap_users x WHERE x.user_id=users.id) AND NOT EXISTS (SELECT 1 FROM external_radius_users x WHERE x.user_id=users.id) AND NOT EXISTS (SELECT 1 FROM external_scim_users x WHERE x.user_id=users.id) AND NOT EXISTS (SELECT 1 FROM social_identities x WHERE x.user_id=users.id AND x.provisioned=true) AND NOT EXISTS (SELECT 1 FROM saml_identities x WHERE x.user_id=users.id AND x.provisioned=true) AND NOT EXISTS (SELECT 1 FROM scim_provisioned x WHERE x.kind='user' AND x.resource_id=users.id)`
	var userID, email string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,email FROM users WHERE lower(username)=lower($1) AND `+local), identifier).Scan(&userID, &email)
	if err == sql.ErrNoRows {
		rows, qerr := s.db.QueryContext(ctx, s.query(`SELECT id,email FROM users WHERE lower(email)=lower($1) AND `+local+` LIMIT 2`), identifier)
		if qerr != nil {
			return qerr
		}
		type match struct{ id, email string }
		var matches []match
		for rows.Next() {
			var m match
			if qerr = rows.Scan(&m.id, &m.email); qerr != nil {
				rows.Close()
				return qerr
			}
			matches = append(matches, m)
		}
		rows.Close()
		if len(matches) != 1 {
			return nil
		} // unknown, or ambiguous
		userID, email, err = matches[0].id, matches[0].email, nil
	}
	if err != nil {
		return err
	}
	var recent int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM password_reset_tokens WHERE user_id=$1 AND created_at>$2`), userID, time.Now().UTC().Add(-passwordResetCooldown)).Scan(&recent); err != nil {
		return err
	}
	if recent > 0 {
		return nil
	}
	token, err := randomToken(32)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(token))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Only the newest link works.
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM password_reset_tokens WHERE user_id=$1`), userID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO password_reset_tokens(token_hash,user_id,expires_at) VALUES($1,$2,$3)`), digest[:], userID, time.Now().UTC().Add(passwordResetLifetime)); err != nil {
		return err
	}
	body := fmt.Sprintf("Someone asked to reset the password for your NativeSSO account.\n\nTo choose a new password, open this link within %d minutes:\n\n%s/login/reset?token=%s\n\nThe link works once. If you did not ask for this, ignore this message; your password has not changed.\n", int(passwordResetLifetime.Minutes()), strings.TrimRight(baseURL, "/"), token)
	id, err := randomUUID()
	if err != nil {
		return err
	}
	if body, err = s.sealSecret("Recovery email:"+id, body); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO email_outbox(id,to_address,subject,body) VALUES($1,$2,$3,$4)`), id, email, "Reset your NativeSSO password", body); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_ = s.Audit(ctx, userID, "user.password_reset_requested", remote, map[string]any{})
	return nil
}

// PasswordResetTokenValid reports whether a token is unused and unexpired.
func (s *Store) PasswordResetTokenValid(ctx context.Context, token string) bool {
	digest := sha256.Sum256([]byte(token))
	var n int
	err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM password_reset_tokens WHERE token_hash=$1 AND used_at IS NULL AND expires_at>$2`), digest[:], time.Now().UTC()).Scan(&n)
	return err == nil && n == 1
}

// ResetPasswordWithToken sets a new password once, ends all of the account's
// sessions and OIDC tokens, and burns every outstanding reset link. MFA is not
// bypassed: the next sign-in still asks for the second factor.
func (s *Store) ResetPasswordWithToken(ctx context.Context, token, newPassword, remote string) error {
	// Look the token up before the expensive hash: an invalid link must not cost a 64 MiB Argon2 run. The same
	// checks run again inside the transaction below.
	if !s.PasswordResetTokenValid(ctx, token) {
		return fmt.Errorf("this reset link is invalid or has expired")
	}
	hash, err := password.Hash(newPassword)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(token))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var userID string
	var expires time.Time
	var used sql.NullTime
	if err = tx.QueryRowContext(ctx, s.query(`SELECT t.user_id,t.expires_at,t.used_at FROM password_reset_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1 AND u.active=true`), digest[:]).Scan(&userID, &expires, &used); err != nil {
		return fmt.Errorf("this reset link is invalid or has expired")
	}
	now := time.Now().UTC()
	if used.Valid || !expires.After(now) {
		return fmt.Errorf("this reset link is invalid or has expired")
	}
	result, err := tx.ExecContext(ctx, s.query(`UPDATE password_reset_tokens SET used_at=$1 WHERE token_hash=$2 AND used_at IS NULL`), now, digest[:])
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("this reset link is invalid or has expired")
	}
	if _, err = tx.ExecContext(ctx, s.query(`UPDATE users SET password_hash=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2`), hash, userID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM password_reset_tokens WHERE user_id=$1 AND used_at IS NULL`), userID); err != nil {
		return err
	}
	if err = s.revokeUserCredentials(ctx, tx, userID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_ = s.Audit(ctx, userID, "user.password_recovered", remote, map[string]any{})
	return nil
}
