package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"nativesso/internal/domain"
)

// ListUserSessions returns a user's unexpired browser sessions, newest first.
// currentToken marks the session making the request.
func (s *Store) ListUserSessions(ctx context.Context, userID, currentToken string) ([]domain.UserSession, error) {
	current := sha256.Sum256([]byte(currentToken))
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT s.token_hash,s.created_at,s.expires_at,COALESCE(a.auth_method,'unknown'),a.mfa_at IS NOT NULL FROM sessions s LEFT JOIN session_assurance a ON a.session_hash=s.token_hash WHERE s.user_id=$1 AND s.expires_at>$2 ORDER BY s.created_at DESC`), userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []domain.UserSession
	for rows.Next() {
		var hash []byte
		var session domain.UserSession
		if err = rows.Scan(&hash, &session.CreatedAt, &session.ExpiresAt, &session.AuthMethod, &session.MFA); err != nil {
			return nil, err
		}
		session.ID = hex.EncodeToString(hash)
		session.Current = string(hash) == string(current[:])
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

// RevokeUserSession ends one of the user's own sessions other than the current
// one (signing out ends that). Another user's session id is "not found".
func (s *Store) RevokeUserSession(ctx context.Context, userID, id, currentToken, remote string) error {
	hash, err := hex.DecodeString(id)
	if err != nil || len(hash) != sha256.Size {
		return fmt.Errorf("session not found")
	}
	current := sha256.Sum256([]byte(currentToken))
	if string(hash) == string(current[:]) {
		return fmt.Errorf("this is your current session: sign out instead")
	}
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM sessions WHERE token_hash=$1 AND user_id=$2`), hash, userID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("session not found")
	}
	return s.Audit(ctx, userID, "session.revoked", remote, map[string]any{})
}

// RevokeOtherSessions ends every session of the user except the current one.
func (s *Store) RevokeOtherSessions(ctx context.Context, userID, currentToken, remote string) (int, error) {
	current := sha256.Sum256([]byte(currentToken))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM sessions WHERE user_id=$1 AND token_hash<>$2`), userID, current[:])
	if err != nil {
		return 0, err
	}
	n, _ := result.RowsAffected()
	// "Sign out everywhere else" is what a user reaches for after losing a device, so it must also end what that
	// device could still use without a browser session: OIDC tokens and personal API tokens. (Application sessions
	// from the other browsers end with their sign-ins, see ProxySessionUser.)
	for _, table := range []string{"oidc_access_tokens", "oidc_refresh_tokens", "user_api_tokens"} {
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM `+table+` WHERE user_id=$1`), userID); err != nil {
			return 0, err
		}
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return int(n), s.Audit(ctx, userID, "session.revoked_others", remote, map[string]any{"count": n})
}

// ListUserActivity returns the user's own most recent audit events. Payloads
// are left out: they can carry details of other people's accounts.
func (s *Store) ListUserActivity(ctx context.Context, userID string, limit int) ([]domain.AuditEvent, error) {
	if limit < 1 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT id,occurred_at,event_type,COALESCE(CAST(remote_address AS text),'') FROM audit_events WHERE actor_id=$1 ORDER BY id DESC LIMIT $2`), userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []domain.AuditEvent
	for rows.Next() {
		var e domain.AuditEvent
		if err = rows.Scan(&e.ID, &e.OccurredAt, &e.EventType, &e.RemoteAddress); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}
