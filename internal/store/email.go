package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

// maxEmailAttempts bounds retries; the delay doubles from one minute up to six hours.
const maxEmailAttempts = 8

// OutboxEmail is a queued message.
type OutboxEmail struct {
	ID, To, Subject, Body string
	Attempts              int
}

// EnqueueEmail stores a message for the worker to deliver. Queuing is durable,
// so messages survive restarts and SMTP outages.
func (s *Store) EnqueueEmail(ctx context.Context, to, subject, body string) (string, error) {
	if _, err := mail.ParseAddress(to); err != nil {
		return "", fmt.Errorf("invalid recipient: %w", err)
	}
	if strings.ContainsAny(subject, "\r\n") || strings.TrimSpace(subject) == "" {
		return "", fmt.Errorf("subject must be a single non-empty line")
	}
	id, err := randomUUID()
	if err != nil {
		return "", err
	}
	// every queued body is sealed at rest, not only recovery links: notifications name accounts and addresses
	if body, err = s.sealSecret("Recovery email:"+id, body); err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO email_outbox(id,to_address,subject,body) VALUES($1,$2,$3,$4)`), id, to, subject, body)
	return id, err
}

// ClaimDueEmail leases one due message, safely across several workers.
func (s *Store) ClaimDueEmail(ctx context.Context, owner string, lease time.Duration) (OutboxEmail, error) {
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx, s.query(`DELETE FROM email_outbox WHERE subject='Reset your NativeSSO password' AND created_at <= $1`), now.Add(-passwordResetLifetime)); err != nil {
		return OutboxEmail{}, err
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT id FROM email_outbox WHERE status='pending' AND next_attempt_at<=$1 AND (lease_until IS NULL OR lease_until<$1) ORDER BY next_attempt_at LIMIT 10`), now)
	if err != nil {
		return OutboxEmail{}, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return OutboxEmail{}, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		result, err := s.db.ExecContext(ctx, s.query(`UPDATE email_outbox SET lease_owner=$1,lease_until=$2 WHERE id=$3 AND status='pending' AND (lease_until IS NULL OR lease_until<$4)`), owner, now.Add(lease), id, now)
		if err != nil {
			return OutboxEmail{}, err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			continue
		}
		var m OutboxEmail
		if err = s.db.QueryRowContext(ctx, s.query(`SELECT id,to_address,subject,body,attempts FROM email_outbox WHERE id=$1`), id).Scan(&m.ID, &m.To, &m.Subject, &m.Body, &m.Attempts); err != nil {
			return OutboxEmail{}, err
		}
		if strings.HasPrefix(m.Body, sealedPrefix) { // messages queued before every body was sealed are plain text
			if m.Body, err = s.openSecret("Recovery email:"+m.ID, m.Body); err != nil {
				return OutboxEmail{}, err
			}
		}
		return m, nil
	}
	return OutboxEmail{}, sql.ErrNoRows
}

// FinishEmail records the delivery result. Failures are retried with
// exponential backoff until maxEmailAttempts, then marked failed.
func (s *Store) FinishEmail(ctx context.Context, owner, id string, sendErr error) error {
	var attempts int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT attempts FROM email_outbox WHERE id=$1 AND lease_owner=$2`), id, owner).Scan(&attempts); err != nil {
		return fmt.Errorf("email lease was lost")
	}
	attempts++
	now := time.Now().UTC()
	if sendErr == nil {
		result, err := s.db.ExecContext(ctx, s.query(`UPDATE email_outbox SET status='sent',body='',attempts=$1,sent_at=$2,lease_owner='',lease_until=NULL,last_error='' WHERE id=$3 AND lease_owner=$4`), attempts, now, id, owner)
		return checkDelivery(result, err)
	}
	message := sendErr.Error()
	if len(message) > 500 {
		message = message[:500]
	}
	status, next := "pending", now.Add(emailBackoff(attempts))
	if attempts >= maxEmailAttempts {
		status = "failed"
	}
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE email_outbox SET status=$1,body=CASE WHEN $1='failed' THEN '' ELSE body END,attempts=$2,next_attempt_at=$3,lease_owner='',lease_until=NULL,last_error=$4 WHERE id=$5 AND lease_owner=$6`), status, attempts, next, message, id, owner)
	return checkDelivery(result, err)
}

func emailBackoff(attempts int) time.Duration {
	d := time.Minute << (attempts - 1)
	if d > 6*time.Hour || d <= 0 {
		d = 6 * time.Hour
	}
	return d
}

// EmailQueueStats reports pending and failed counts for operators.
func (s *Store) EmailQueueStats(ctx context.Context) (pending, failed int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0) FROM email_outbox`).Scan(&pending, &failed)
	return
}

func checkDelivery(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("delivery lease lost before completion")
	}
	return nil
}

// NotifyAccountChange tells a user by email that something about how their
// account signs in changed (a passkey, authenticator, linked identity, API token
// or password), so a borrowed session leaves a trace the owner will see. It is
// best effort: a user with no address, or a queue failure, never blocks the change.
func (s *Store) NotifyAccountChange(ctx context.Context, userID, what, remote string) {
	var email, username string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT email,username FROM users WHERE id=$1 AND active=true`), userID).Scan(&email, &username); err != nil || strings.TrimSpace(email) == "" {
		return
	}
	body := fmt.Sprintf("This is a security notice for the NativeSSO account %q.\n\n%s\n\nIf this was you, no action is needed. If it was not, sign in, change your password and remove anything you do not recognize, then tell an administrator.\n", username, what)
	if remote != "" {
		body += "\nRequest from: " + remote + "\n"
	}
	_, _ = s.EnqueueEmail(ctx, email, "Security change on your NativeSSO account", body)
}
