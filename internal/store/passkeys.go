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

func (s *Store) CreatePasskeyChallenge(ctx context.Context, userID, ceremony, next string, lifetime time.Duration) (string, error) {
	if ceremony != "registration" && ceremony != "authentication" {
		return "", fmt.Errorf("invalid passkey ceremony")
	}
	challenge, err := randomToken(32)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(challenge))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM passkey_challenges WHERE expires_at<=CURRENT_TIMESTAMP`)
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO passkey_challenges(challenge_hash,user_id,ceremony,next_path,expires_at) VALUES($1,$2,$3,$4,$5)`), digest[:], userID, ceremony, next, time.Now().UTC().Add(lifetime))
	return challenge, err
}

func (s *Store) PasskeyChallenge(ctx context.Context, challenge, ceremony string) (domain.User, string, error) {
	var user domain.User
	var next string
	digest := sha256.Sum256([]byte(challenge))
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,c.next_path FROM passkey_challenges c JOIN users u ON u.id=c.user_id WHERE c.challenge_hash=$1 AND c.ceremony=$2 AND c.expires_at>CURRENT_TIMESTAMP AND u.active=true`), digest[:], ceremony).Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt, &next)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.User{}, "", fmt.Errorf("passkey challenge expired")
	}
	return user, next, err
}

func (s *Store) DeletePasskeyChallenge(ctx context.Context, challenge string) error {
	digest := sha256.Sum256([]byte(challenge))
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM passkey_challenges WHERE challenge_hash=$1`), digest[:])
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("passkey challenge expired")
	}
	return nil
}

func (s *Store) CreatePasskeyCredential(ctx context.Context, actorID string, credential domain.PasskeyCredential, remote string) error {
	credential.Name = strings.TrimSpace(credential.Name)
	if credential.Name == "" || len(credential.Name) > 100 {
		return fmt.Errorf("passkey name must contain 1 to 100 characters")
	}
	_, err := s.db.ExecContext(ctx, s.query(`INSERT INTO passkey_credentials(id,user_id,name,public_key,algorithm,sign_count,transports,aaguid) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`), credential.ID, credential.UserID, credential.Name, credential.PublicKey, credential.Algorithm, credential.SignCount, credential.Transports, credential.AAGUID)
	if err != nil {
		return fmt.Errorf("save passkey: %w", err)
	}
	return s.Audit(ctx, actorID, "mfa.passkey_registered", remote, map[string]any{"credential_id": credential.ID, "name": credential.Name})
}

func (s *Store) ListPasskeyCredentials(ctx context.Context, userID string) ([]domain.PasskeyCredential, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT id,user_id,name,public_key,algorithm,sign_count,transports,aaguid,created_at,last_used_at FROM passkey_credentials WHERE user_id=$1 ORDER BY created_at`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []domain.PasskeyCredential
	for rows.Next() {
		var item domain.PasskeyCredential
		if err = rows.Scan(&item.ID, &item.UserID, &item.Name, &item.PublicKey, &item.Algorithm, &item.SignCount, &item.Transports, &item.AAGUID, &item.CreatedAt, &item.LastUsedAt); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) PasskeyCredential(ctx context.Context, id string) (domain.PasskeyCredential, error) {
	var item domain.PasskeyCredential
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,user_id,name,public_key,algorithm,sign_count,transports,aaguid,created_at,last_used_at FROM passkey_credentials WHERE id=$1`), id).Scan(&item.ID, &item.UserID, &item.Name, &item.PublicKey, &item.Algorithm, &item.SignCount, &item.Transports, &item.AAGUID, &item.CreatedAt, &item.LastUsedAt)
	return item, err
}

func (s *Store) PasskeyLoginUser(ctx context.Context, username string) (domain.User, []domain.PasskeyCredential, error) {
	var user domain.User
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,username,email,display_name,is_admin,active,created_at FROM users WHERE lower(username)=lower($1) AND active=true`), strings.TrimSpace(username)).Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt)
	if err != nil {
		return domain.User{}, nil, fmt.Errorf("passkey sign-in unavailable")
	}
	credentials, err := s.ListPasskeyCredentials(ctx, user.ID)
	if err != nil {
		return domain.User{}, nil, err
	}
	if len(credentials) == 0 {
		return domain.User{}, nil, fmt.Errorf("passkey sign-in unavailable")
	}
	return user, credentials, nil
}

func (s *Store) UpdatePasskeyUse(ctx context.Context, userID, id string, signCount uint32, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE passkey_credentials SET sign_count=$1,last_used_at=CURRENT_TIMESTAMP WHERE id=$2 AND user_id=$3 AND (sign_count=0 OR sign_count<$1)`), signCount, id, userID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("passkey signature counter did not advance")
	}
	return s.Audit(ctx, userID, "auth.passkey_verified", remote, map[string]any{"credential_id": id})
}

func (s *Store) DeletePasskeyCredential(ctx context.Context, userID, id, remote string) error {
	if err := s.guardLastFactor(ctx, userID, false, 1); err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM passkey_credentials WHERE id=$1 AND user_id=$2`), id, userID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("passkey not found")
	}
	return s.Audit(ctx, userID, "mfa.passkey_deleted", remote, map[string]any{"credential_id": id})
}

// maxDiscoverableChallenges bounds the unauthenticated sign-in challenges that may be pending at once.
const maxDiscoverableChallenges = 5000

// CreateDiscoverablePasskeyChallenge starts a sign-in that does not name the user: the passkey itself says who is signing in.
func (s *Store) CreateDiscoverablePasskeyChallenge(ctx context.Context, next string, lifetime time.Duration) (string, error) {
	challenge, err := randomToken(32)
	if err != nil {
		return "", err
	}
	_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM passkey_discoverable_challenges WHERE expires_at<=$1`), time.Now().UTC())
	var pending int
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkey_discoverable_challenges`).Scan(&pending); err != nil {
		return "", err
	}
	if pending >= maxDiscoverableChallenges {
		return "", fmt.Errorf("too many sign-in attempts in progress: try again shortly")
	}
	digest := sha256.Sum256([]byte(challenge))
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO passkey_discoverable_challenges(challenge_hash,next_path,expires_at) VALUES($1,$2,$3)`), digest[:], next, time.Now().UTC().Add(lifetime))
	return challenge, err
}

// ConsumeDiscoverablePasskeyChallenge uses up a challenge from CreateDiscoverablePasskeyChallenge and returns its next path. A challenge works once.
func (s *Store) ConsumeDiscoverablePasskeyChallenge(ctx context.Context, challenge string) (string, error) {
	digest := sha256.Sum256([]byte(challenge))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var next string
	err = tx.QueryRowContext(ctx, s.query(`SELECT next_path FROM passkey_discoverable_challenges WHERE challenge_hash=$1 AND expires_at>$2`), digest[:], time.Now().UTC()).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("passkey challenge expired")
	}
	if err != nil {
		return "", err
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM passkey_discoverable_challenges WHERE challenge_hash=$1`), digest[:])
	if err != nil {
		return "", err
	}
	if changed, cerr := result.RowsAffected(); cerr != nil || changed != 1 {
		return "", fmt.Errorf("passkey challenge expired")
	}
	return next, tx.Commit()
}

// PasskeyUserByID returns an active user, for a sign-in the passkey identified.
func (s *Store) PasskeyUserByID(ctx context.Context, id string) (domain.User, error) {
	var user domain.User
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,username,email,display_name,is_admin,active,created_at FROM users WHERE id=$1 AND active=true`), id).Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt)
	if err != nil {
		return domain.User{}, fmt.Errorf("passkey sign-in unavailable")
	}
	return user, nil
}
