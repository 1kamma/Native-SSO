package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"nativesso/internal/domain"
)

const (
	// CeremonyStepUp is a passkey assertion for step-up of an existing session. It is stored as an "authentication"
	// row whose next path carries stepUpMark, so a step-up challenge is never accepted at sign-in and the reverse
	// (the column's check constraint only knows registration and authentication).
	CeremonyStepUp              = "stepup"
	stepUpMark                  = "\x1fstepup\x1f"
	maxPasskeyChallengesPerUser = 10
)

func (s *Store) CreatePasskeyChallenge(ctx context.Context, userID, ceremony, next string, lifetime time.Duration) (string, error) {
	if ceremony != "registration" && ceremony != "authentication" && ceremony != CeremonyStepUp {
		return "", fmt.Errorf("invalid passkey ceremony")
	}
	if ceremony == CeremonyStepUp {
		ceremony, next = "authentication", stepUpMark+next
	}
	challenge, err := randomToken(32)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(challenge))
	_, _ = s.db.ExecContext(ctx, `DELETE FROM passkey_challenges WHERE expires_at<=CURRENT_TIMESTAMP`)
	// Keep only the newest few per user, so repeated begin requests cannot grow the table without bound.
	_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM passkey_challenges WHERE user_id=$1 AND challenge_hash NOT IN (SELECT challenge_hash FROM passkey_challenges WHERE user_id=$1 ORDER BY created_at DESC LIMIT $2)`), userID, maxPasskeyChallengesPerUser-1)
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO passkey_challenges(challenge_hash,user_id,ceremony,next_path,expires_at) VALUES($1,$2,$3,$4,$5)`), digest[:], userID, ceremony, next, time.Now().UTC().Add(lifetime))
	return challenge, err
}

func (s *Store) PasskeyChallenge(ctx context.Context, challenge, ceremony string) (domain.User, string, error) {
	var user domain.User
	var next string
	digest := sha256.Sum256([]byte(challenge))
	stepUp := ceremony == CeremonyStepUp
	if stepUp {
		ceremony = "authentication"
	}
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,c.next_path FROM passkey_challenges c JOIN users u ON u.id=c.user_id WHERE c.challenge_hash=$1 AND c.ceremony=$2 AND c.expires_at>CURRENT_TIMESTAMP AND u.active=true`), digest[:], ceremony).Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt, &next)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.User{}, "", fmt.Errorf("passkey challenge expired")
	}
	if err != nil {
		return user, next, err
	}
	// Sign-in and step-up challenges are not interchangeable.
	if marked := strings.HasPrefix(next, stepUpMark); marked != stepUp {
		return domain.User{}, "", fmt.Errorf("passkey challenge expired")
	} else if marked {
		next = strings.TrimPrefix(next, stepUpMark)
	}
	return user, next, nil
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

// A sign-in that names no user starts with a challenge that anyone may ask for, so it must cost the server nothing to
// issue: otherwise a few dozen clients could fill a global table (it used to be capped at 5,000 pending challenges)
// and stop username-less passkey sign-in for everyone. The challenge is therefore stateless: random bytes, an
// expiry and the page to return to, signed with a key derived from the encryption key (shared by every node). Only a
// sign-in that really succeeds writes anything, to remember the challenge as used.
const discoverableChallengePurpose = "nativesso-passkey-challenge:v1:"

var processChallengeKey = func() []byte { k := make([]byte, 32); _, _ = rand.Read(k); return k }()

func (s *Store) discoverableChallengeKey() []byte {
	if len(s.encryptionKey) == 0 {
		return processChallengeKey // development without an encryption key: valid on this process only
	}
	sum := sha256.Sum256(append([]byte(discoverableChallengePurpose), s.encryptionKey...))
	return sum[:]
}

func (s *Store) signDiscoverableChallenge(body string) string {
	mac := hmac.New(sha256.New, s.discoverableChallengeKey())
	mac.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// CreateDiscoverablePasskeyChallenge starts a sign-in that does not name the user: the passkey itself says who is signing in.
// Nothing is stored. The challenge is the signed token base64url-encoded as a whole: a WebAuthn challenge is bytes that the
// browser decodes from base64url (and echoes in the same encoding), and the token itself contains dots.
func (s *Store) CreateDiscoverablePasskeyChallenge(ctx context.Context, next string, lifetime time.Duration) (string, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(random) + "." + strconv.FormatInt(time.Now().UTC().Add(lifetime).Unix(), 10) + "." + base64.RawURLEncoding.EncodeToString([]byte(next))
	return base64.RawURLEncoding.EncodeToString([]byte(body + "." + s.signDiscoverableChallenge(body))), nil
}

// discoverableChallengeToken returns the signed token inside a challenge, or "" when it is not one.
func discoverableChallengeToken(challenge string) string {
	token, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil {
		return ""
	}
	return string(token)
}

// VerifyDiscoverablePasskeyChallenge checks a challenge from CreateDiscoverablePasskeyChallenge (signature, expiry, not
// used before) and returns its next path. It changes nothing: call UseDiscoverablePasskeyChallenge once the assertion
// has been verified.
func (s *Store) VerifyDiscoverablePasskeyChallenge(ctx context.Context, challenge string) (string, error) {
	parts := strings.Split(discoverableChallengeToken(challenge), ".")
	if len(parts) != 4 {
		return "", fmt.Errorf("passkey challenge expired")
	}
	body := strings.Join(parts[:3], ".")
	if !hmac.Equal([]byte(parts[3]), []byte(s.signDiscoverableChallenge(body))) {
		return "", fmt.Errorf("passkey challenge expired")
	}
	expires, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().UTC().Unix() > expires {
		return "", fmt.Errorf("passkey challenge expired")
	}
	next, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("passkey challenge expired")
	}
	digest := sha256.Sum256([]byte(challenge))
	var used int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM passkey_discoverable_challenges WHERE challenge_hash=$1`), digest[:]).Scan(&used); err != nil {
		return "", err
	}
	if used > 0 {
		return "", fmt.Errorf("passkey challenge expired")
	}
	return string(next), nil
}

// UseDiscoverablePasskeyChallenge records a challenge as used after a successful sign-in; a second use fails. Rows exist
// only for sign-ins that succeeded, so they cannot be created by anonymous requests.
func (s *Store) UseDiscoverablePasskeyChallenge(ctx context.Context, challenge string) error {
	parts := strings.Split(discoverableChallengeToken(challenge), ".")
	if len(parts) != 4 {
		return fmt.Errorf("passkey challenge expired")
	}
	expires, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return fmt.Errorf("passkey challenge expired")
	}
	// Replay markers outlive the challenge by a margin, so clock skew between nodes cannot reopen the window.
	_, _ = s.db.ExecContext(ctx, s.query(`DELETE FROM passkey_discoverable_challenges WHERE expires_at<=$1`), time.Now().UTC().Add(-10*time.Minute))
	digest := sha256.Sum256([]byte(challenge))
	result, err := s.db.ExecContext(ctx, s.query(`INSERT INTO passkey_discoverable_challenges(challenge_hash,next_path,expires_at) VALUES($1,'',$2) ON CONFLICT DO NOTHING`), digest[:], time.Unix(expires, 0).UTC())
	if err != nil {
		return err
	}
	if changed, cerr := result.RowsAffected(); cerr != nil || changed != 1 {
		return fmt.Errorf("passkey challenge expired")
	}
	return nil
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
