package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
)

const (
	emailVerificationLifetime = 24 * time.Hour
	emailVerificationCooldown = 2 * time.Minute
	// verifiedByLink is recorded as verified_by when the user confirmed the address through an emailed link.
	verifiedByLink = "link"
)

// ErrEmailLinkInvalid is returned for a verification link that is unknown, used, expired or no longer matches the
// account's address.
var ErrEmailLinkInvalid = errors.New("this verification link is invalid or has expired")

// emailDeniedSQL is true while an administrator has denied the user's current address.
func emailDeniedSQL(alias string) string {
	return `EXISTS (SELECT 1 FROM user_email_denials d WHERE d.user_id=` + alias + `.id AND lower(d.email)=lower(` + alias + `.email))`
}

// ListEmailReviews lists every user with an email address and where its verification stands.
func (s *Store) ListEmailReviews(ctx context.Context) ([]domain.EmailReview, error) {
	return s.emailReviews(ctx, "")
}

// UserEmailReview reports where one user's address stands; State is "" when the user has no address.
func (s *Store) UserEmailReview(ctx context.Context, userID string) (domain.EmailReview, error) {
	list, err := s.emailReviews(ctx, userID)
	if err != nil || len(list) == 0 {
		return domain.EmailReview{}, err
	}
	return list[0], nil
}

func (s *Store) emailReviews(ctx context.Context, userID string) ([]domain.EmailReview, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT u.id,u.username,u.display_name,u.email,u.active,u.is_admin,
		COALESCE(v.verified_by,''),v.verified_at,COALESCE(d.denied_by,''),d.denied_at,t.created_at
		FROM users u
		LEFT JOIN user_verified_emails v ON v.user_id=u.id AND lower(v.email)=lower(u.email)
		LEFT JOIN user_email_denials d ON d.user_id=u.id AND lower(d.email)=lower(u.email)
		LEFT JOIN email_verification_tokens t ON t.user_id=u.id AND lower(t.email)=lower(u.email) AND t.used_at IS NULL AND t.expires_at>$1
		WHERE u.email<>'' AND ($2='' OR u.id=$2) ORDER BY lower(u.username)`), time.Now().UTC(), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]string{}
	var out []domain.EmailReview
	for rows.Next() {
		var r domain.EmailReview
		var verifiedBy, deniedBy string
		var verifiedAt, deniedAt, linkAt sql.NullTime
		if err = rows.Scan(&r.UserID, &r.Username, &r.DisplayName, &r.Email, &r.Active, &r.IsAdmin, &verifiedBy, &verifiedAt, &deniedBy, &deniedAt, &linkAt); err != nil {
			return nil, err
		}
		switch {
		case verifiedAt.Valid:
			r.State, r.By, r.At = "verified", verifiedBy, verifiedAt.Time
		case deniedAt.Valid:
			r.State, r.By, r.At = "denied", deniedBy, deniedAt.Time
		case linkAt.Valid:
			r.State, r.At = "link_sent", linkAt.Time
		default:
			r.State = "unverified"
		}
		out = append(out, r)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		out[i].By = s.describeEmailActor(ctx, out[i].By, names)
	}
	return out, nil
}

// describeEmailActor turns a stored verified_by/denied_by value into words for the page.
func (s *Store) describeEmailActor(ctx context.Context, by string, cache map[string]string) string {
	switch {
	case by == "":
		return ""
	case by == verifiedByLink:
		return "the user, through the emailed link"
	case strings.HasPrefix(by, "source:"):
		return "a trusted sign-in source"
	}
	if name, ok := cache[by]; ok {
		return name
	}
	var name string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT username FROM users WHERE id=$1`), by).Scan(&name); err != nil {
		name = "a removed user"
	}
	cache[by] = name
	return name
}

// currentEmail returns the user's stored address, or an error when there is none.
func (s *Store) currentEmail(ctx context.Context, userID string) (string, error) {
	var email string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT email FROM users WHERE id=$1`), userID).Scan(&email); err != nil {
		if err == sql.ErrNoRows {
			return "", fmt.Errorf("user not found")
		}
		return "", err
	}
	email = strings.TrimSpace(email)
	if email == "" {
		return "", fmt.Errorf("the user has no email address")
	}
	return email, nil
}

// DenyUserEmail rejects the user's current address: it is not verified, cannot be confirmed through a link, and
// outstanding links stop working. Changing the address, or accepting it, ends the denial.
func (s *Store) DenyUserEmail(ctx context.Context, actorID, userID, remote string) error {
	if err := s.requireAffectsUser(ctx, userID); err != nil {
		return err
	}
	email, err := s.currentEmail(ctx, userID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{`DELETE FROM user_verified_emails WHERE user_id=$1`, `DELETE FROM email_verification_tokens WHERE user_id=$1`} {
		if _, err = tx.ExecContext(ctx, s.query(q), userID); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO user_email_denials(user_id,email,denied_by) VALUES($1,$2,$3)
		ON CONFLICT(user_id) DO UPDATE SET email=excluded.email,denied_by=excluded.denied_by,denied_at=CURRENT_TIMESTAMP`), userID, email, actorID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "user.email_denied", remote, map[string]any{"user_id": userID, "email": email})
}

// SendEmailVerification emails the user a single-use link that confirms their current address. An administrator
// may send it to anyone they may change; a user may send it to themselves. A denied address gets no link, and a
// second request inside the cooldown is refused so the mailbox cannot be flooded.
func (s *Store) SendEmailVerification(ctx context.Context, actorID, userID, baseURL, remote string) error {
	if actorID != userID {
		if err := s.requireAffectsUser(ctx, userID); err != nil {
			return err
		}
	}
	var email string
	var verified, denied bool
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.email,`+emailVerifiedSQL("u")+`,`+emailDeniedSQL("u")+` FROM users u WHERE u.id=$1 AND u.active=true`), userID).Scan(&email, &verified, &denied)
	if err == sql.ErrNoRows {
		return fmt.Errorf("user not found or disabled")
	}
	if err != nil {
		return err
	}
	email = strings.TrimSpace(email)
	switch {
	case email == "":
		return fmt.Errorf("the user has no email address")
	case verified:
		return fmt.Errorf("the address %s is already verified", email)
	case denied:
		return fmt.Errorf("the address %s was denied by an administrator", email)
	}
	var recent int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM email_verification_tokens WHERE user_id=$1 AND created_at>$2`), userID, time.Now().UTC().Add(-emailVerificationCooldown)).Scan(&recent); err != nil {
		return err
	}
	if recent > 0 {
		return fmt.Errorf("a verification link was sent less than %d minutes ago", int(emailVerificationCooldown.Minutes()))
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
	// Only the newest link works (and the review list relies on there being at most one).
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM email_verification_tokens WHERE user_id=$1`), userID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO email_verification_tokens(token_hash,user_id,email,requested_by,expires_at) VALUES($1,$2,$3,$4,$5)`), digest[:], userID, email, actorID, time.Now().UTC().Add(emailVerificationLifetime)); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	body := fmt.Sprintf("Please confirm that %s is your email address for your NativeSSO account.\n\nOpen this link within %d hours and press Confirm:\n\n%s/verify-email?token=%s\n\nThe link works once. If you do not have a NativeSSO account, ignore this message.\n", email, int(emailVerificationLifetime.Hours()), strings.TrimRight(baseURL, "/"), token)
	if _, err = s.EnqueueEmail(ctx, email, "Confirm your email address", body); err != nil {
		_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM email_verification_tokens WHERE token_hash=$1`), digest[:])
		return err
	}
	return s.Audit(ctx, actorID, "user.email_verification_sent", remote, map[string]any{"user_id": userID, "email": email})
}

// EmailVerificationTokenValid reports the address an unused, unexpired link would confirm, or "" when it would not.
func (s *Store) EmailVerificationTokenValid(ctx context.Context, token string) string {
	digest := sha256.Sum256([]byte(token))
	var email string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT t.email FROM email_verification_tokens t JOIN users u ON u.id=t.user_id
		WHERE t.token_hash=$1 AND t.used_at IS NULL AND t.expires_at>$2 AND u.active=true AND lower(u.email)=lower(t.email) AND NOT `+emailDeniedSQL("u")),
		digest[:], time.Now().UTC()).Scan(&email)
	if err != nil {
		return ""
	}
	return email
}

// ConfirmEmailVerification uses a link once. It verifies the address only while it is still the account's address
// and has not been denied in the meantime.
func (s *Store) ConfirmEmailVerification(ctx context.Context, token, remote string) error {
	digest := sha256.Sum256([]byte(token))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var userID, email string
	err = tx.QueryRowContext(ctx, s.query(`SELECT t.user_id,t.email FROM email_verification_tokens t JOIN users u ON u.id=t.user_id
		WHERE t.token_hash=$1 AND t.used_at IS NULL AND t.expires_at>$2 AND u.active=true AND lower(u.email)=lower(t.email) AND NOT `+emailDeniedSQL("u")),
		digest[:], time.Now().UTC()).Scan(&userID, &email)
	if err == sql.ErrNoRows {
		return ErrEmailLinkInvalid
	}
	if err != nil {
		return err
	}
	// The conditional update makes a link single-use even when two requests race.
	res, err := tx.ExecContext(ctx, s.query(`UPDATE email_verification_tokens SET used_at=$1 WHERE token_hash=$2 AND used_at IS NULL`), time.Now().UTC(), digest[:])
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrEmailLinkInvalid
	}
	if err = s.recordVerifiedEmail(ctx, tx, userID, email, verifiedByLink); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM email_verification_tokens WHERE user_id=$1 AND token_hash<>$2`), userID, digest[:]); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, userID, "user.email_verified", remote, map[string]any{"user_id": userID, "email": email, "via": "link"})
}
