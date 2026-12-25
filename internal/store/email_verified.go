package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// emailVerifiedSQL is a SELECT column that is true while the user's stored address is the one that was verified.
// Verification is recorded against the address itself (user_verified_emails.email), so any change of the address,
// by an administrator, a directory or SCIM synchronization or anything else, ends it without each writer having to
// remember to clear a flag.
func emailVerifiedSQL(alias string) string {
	return `(` + alias + `.email<>'' AND EXISTS (SELECT 1 FROM user_verified_emails v WHERE v.user_id=` + alias + `.id AND lower(v.email)=lower(` + alias + `.email)))`
}

// SetUserEmailVerified records, or withdraws, the confirmation of a user's current address. Marking requires the
// same rights as changing the user, and nobody may confirm their own address.
func (s *Store) SetUserEmailVerified(ctx context.Context, actorID, userID string, verified bool, remote string) error {
	if err := s.requireAffectsUser(ctx, userID); err != nil {
		return err
	}
	if verified && actorID != "" && actorID == userID {
		return fmt.Errorf("you cannot verify your own email address")
	}
	var email string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT email FROM users WHERE id=$1`), userID).Scan(&email); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("user not found")
		}
		return err
	}
	email = strings.TrimSpace(email)
	if verified && email == "" {
		return fmt.Errorf("the user has no email address")
	}
	if verified {
		if taken, takenErr := emailTakenByOther(ctx, s.db, s, email, userID); takenErr != nil {
			return takenErr
		} else if taken {
			return fmt.Errorf("the email address is already used by another account")
		}
	}
	// Accepting or resetting the address also ends a denial and any outstanding verification link.
	for _, q := range []string{`DELETE FROM user_email_denials WHERE user_id=$1`, `DELETE FROM email_verification_tokens WHERE user_id=$1`} {
		if _, err := s.db.ExecContext(ctx, s.query(q), userID); err != nil {
			return err
		}
	}
	if !verified {
		if _, err := s.db.ExecContext(ctx, s.query(`DELETE FROM user_verified_emails WHERE user_id=$1`), userID); err != nil {
			return err
		}
	} else if err := s.recordVerifiedEmail(ctx, s.db, userID, email, actorID); err != nil {
		return err
	}
	event := "user.email_verified"
	if !verified {
		event = "user.email_unverified"
	}
	return s.Audit(ctx, actorID, event, remote, map[string]any{"user_id": userID, "email": email})
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// recordVerifiedEmail stores the confirmation. verifiedBy is the administrator, or a label such as "source:<id>"
// for an address a trusted identity provider vouched for.
func (s *Store) recordVerifiedEmail(ctx context.Context, db execer, userID, email, verifiedBy string) error {
	_, err := db.ExecContext(ctx, s.query(`INSERT INTO user_verified_emails(user_id,email,verified_by) VALUES($1,$2,$3)
		ON CONFLICT(user_id) DO UPDATE SET email=excluded.email,verified_by=excluded.verified_by,verified_at=CURRENT_TIMESTAMP`), userID, email, verifiedBy)
	return err
}
