package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
)

const (
	// UserAPITokenPrefix marks a user's temporary API token, so it is never mistaken for a service-account token.
	UserAPITokenPrefix = "nsu_"
	// MaxUserAPITokenLifetime is the longest a temporary token may live.
	MaxUserAPITokenLifetime = 24 * time.Hour
	// MinUserAPITokenLifetime is the shortest.
	MinUserAPITokenLifetime = 5 * time.Minute
	maxActiveUserAPITokens  = 10
)

// CreateUserAPIToken makes a temporary API token that acts as the user until it expires or is revoked. The
// token is returned once; only its SHA-256 digest is stored.
func (s *Store) CreateUserAPIToken(ctx context.Context, userID, name string, lifetime time.Duration, remote string) (domain.UserAPIToken, string, error) {
	name = strings.TrimSpace(name)
	if len(name) > 60 {
		return domain.UserAPIToken{}, "", fmt.Errorf("the name may have at most 60 characters")
	}
	if lifetime < MinUserAPITokenLifetime || lifetime > MaxUserAPITokenLifetime {
		return domain.UserAPIToken{}, "", fmt.Errorf("a temporary token lasts between %d minutes and %d hours", int(MinUserAPITokenLifetime.Minutes()), int(MaxUserAPITokenLifetime.Hours()))
	}
	now := time.Now().UTC()
	_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM user_api_tokens WHERE expires_at<=$1`), now)
	var active int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM user_api_tokens WHERE user_id=$1`), userID).Scan(&active); err != nil {
		return domain.UserAPIToken{}, "", err
	}
	if active >= maxActiveUserAPITokens {
		return domain.UserAPIToken{}, "", fmt.Errorf("you already have %d active tokens: revoke one first", maxActiveUserAPITokens)
	}
	id, err := randomUUID()
	if err != nil {
		return domain.UserAPIToken{}, "", err
	}
	secret, err := randomToken(40)
	if err != nil {
		return domain.UserAPIToken{}, "", err
	}
	token := UserAPITokenPrefix + secret
	digest := sha256.Sum256([]byte(token))
	expires := now.Add(lifetime)
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO user_api_tokens(id,user_id,token_hash,name,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6)`), id, userID, digest[:], name, now, expires); err != nil {
		return domain.UserAPIToken{}, "", err
	}
	_ = s.Audit(ctx, userID, "api_token.created", remote, map[string]any{"token_id": id, "name": name, "expires_at": expires.Format(time.RFC3339)})
	return domain.UserAPIToken{ID: id, Name: name, CreatedAt: now, ExpiresAt: expires}, token, nil
}

// ListUserAPITokens returns the user's tokens that have not expired, newest first.
func (s *Store) ListUserAPITokens(ctx context.Context, userID string) ([]domain.UserAPIToken, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT id,name,created_at,expires_at,last_used_at FROM user_api_tokens WHERE user_id=$1 AND expires_at>$2 ORDER BY created_at DESC`), userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.UserAPIToken
	for rows.Next() {
		var t domain.UserAPIToken
		var used sql.NullTime
		if err = rows.Scan(&t.ID, &t.Name, &t.CreatedAt, &t.ExpiresAt, &used); err != nil {
			return nil, err
		}
		if used.Valid {
			v := used.Time
			t.LastUsedAt = &v
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeUserAPIToken ends one of the user's own tokens at once.
func (s *Store) RevokeUserAPIToken(ctx context.Context, userID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM user_api_tokens WHERE id=$1 AND user_id=$2`), id, userID)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("token not found")
	}
	return s.Audit(ctx, userID, "api_token.revoked", remote, map[string]any{"token_id": id})
}

// UserByAPIToken finds the active user a live temporary token belongs to.
func (s *Store) UserByAPIToken(ctx context.Context, token string) (domain.User, domain.UserAPIToken, error) {
	var user domain.User
	var t domain.UserAPIToken
	var used sql.NullTime
	digest := sha256.Sum256([]byte(token))
	now := time.Now().UTC()
	err := s.db.QueryRowContext(ctx, s.query(`SELECT t.id,t.name,t.created_at,t.expires_at,t.last_used_at,u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at
        FROM user_api_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1 AND t.expires_at>$2 AND u.active=true`), digest[:], now).
		Scan(&t.ID, &t.Name, &t.CreatedAt, &t.ExpiresAt, &used, &user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt)
	if err != nil {
		return domain.User{}, domain.UserAPIToken{}, fmt.Errorf("invalid token")
	}
	if used.Valid {
		v := used.Time
		t.LastUsedAt = &v
	}
	// record use, at most once a minute
	_, _ = s.db.ExecContext(ctx, s.query(`UPDATE user_api_tokens SET last_used_at=$1 WHERE id=$2 AND (last_used_at IS NULL OR last_used_at<$3)`), now, t.ID, now.Add(-time.Minute))
	return user, t, nil
}

// revokeUserAPITokens ends every personal API token of one user. A token carries the rights its owner held when
// it was minted, so a change that lowers those rights (MFA turned off, administrator rights lost) ends the tokens
// rather than leaving them to come back to life if the rights are granted again.
func (s *Store) revokeUserAPITokens(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, s.query(`DELETE FROM user_api_tokens WHERE user_id=$1`), userID)
	return err
}

// revokeGroupAPITokens ends the personal API tokens of everyone in a group, directly or through a nested child
// group: the people whose rights a change to that group can lower.
func (s *Store) revokeGroupAPITokens(ctx context.Context, groupID string) error {
	_, err := s.db.ExecContext(ctx, s.query(`DELETE FROM user_api_tokens WHERE user_id IN (
		WITH RECURSIVE eg(user_id,gid) AS (SELECT user_id,group_id FROM group_memberships UNION SELECT e.user_id,p.parent_group_id FROM group_parents p JOIN eg e ON p.child_group_id=e.gid)
		SELECT user_id FROM eg WHERE gid=$1)`), groupID)
	return err
}
