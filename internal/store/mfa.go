package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/mfa"
)

func (s *Store) MFAStatus(ctx context.Context, userID string) (domain.MFAStatus, error) {
	var status domain.MFAStatus
	err := s.db.QueryRowContext(ctx, s.query(`SELECT EXISTS(SELECT 1 FROM user_mfa WHERE user_id=$1 AND enabled=true),(SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id=$1 AND used_at IS NULL),(SELECT COUNT(*) FROM passkey_credentials WHERE user_id=$1),EXISTS(SELECT 1 FROM user_security_preferences WHERE user_id=$1 AND mfa_always=true)`), userID).Scan(&status.Enabled, &status.RecoveryCodes, &status.Passkeys, &status.Always)
	return status, err
}

// SetMFAAlways records whether a user wants a second factor on every sign-in.
// Turning it on needs an enrolled authenticator or passkey, otherwise the user
// could never sign in again.
func (s *Store) SetMFAAlways(ctx context.Context, userID string, always bool, remote string) error {
	if always {
		status, err := s.MFAStatus(ctx, userID)
		if err != nil {
			return err
		}
		if !status.Enabled && status.Passkeys == 0 {
			return fmt.Errorf("set up an authenticator or a passkey before requiring multifactor authentication")
		}
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO user_security_preferences(user_id,mfa_always,updated_at) VALUES($1,$2,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET mfa_always=$2,updated_at=CURRENT_TIMESTAMP`), userID, always); err != nil {
		return err
	}
	return s.Audit(ctx, userID, "mfa.preference_changed", remote, map[string]any{"always": always})
}

// guardLastFactor refuses to remove the last second factor while the user
// requires multifactor sign-in: the account would be locked out.
func (s *Store) guardLastFactor(ctx context.Context, userID string, removingTOTP bool, removingPasskeys int) error {
	status, err := s.MFAStatus(ctx, userID)
	if err != nil {
		return err
	}
	if !status.Always {
		return nil
	}
	totp := status.Enabled
	if removingTOTP {
		totp = false
	}
	if !totp && status.Passkeys-removingPasskeys <= 0 {
		return fmt.Errorf("you require multifactor sign-in: switch that off before removing your last authenticator or passkey")
	}
	return nil
}

func (s *Store) BeginTOTPEnrollment(ctx context.Context, userID, remote string) (string, error) {
	secret, encoded, err := mfa.GenerateSecret()
	if err != nil {
		return "", err
	}
	ciphertext, nonce, err := s.encryptMFASecret(userID, secret)
	if err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO user_mfa(user_id,pending_ciphertext,pending_nonce) VALUES($1,$2,$3) ON CONFLICT(user_id) DO UPDATE SET pending_ciphertext=$2,pending_nonce=$3,updated_at=CURRENT_TIMESTAMP`), userID, ciphertext, nonce)
	if err != nil {
		return "", err
	}
	_ = s.Audit(ctx, userID, "mfa.totp_enrollment_started", remote, map[string]any{})
	return encoded, nil
}

func (s *Store) ActivateTOTP(ctx context.Context, userID, code, remote string) ([]string, error) {
	var ciphertext, nonce []byte
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT pending_ciphertext,pending_nonce FROM user_mfa WHERE user_id=$1 AND pending_ciphertext IS NOT NULL`), userID).Scan(&ciphertext, &nonce); err != nil {
		return nil, fmt.Errorf("TOTP enrollment has not been started")
	}
	secret, err := s.decryptMFASecret(userID, ciphertext, nonce)
	if err != nil {
		return nil, err
	}
	counter, valid := mfa.Verify(secret, code, time.Now().UTC())
	if !valid {
		return nil, fmt.Errorf("invalid authenticator code")
	}
	recovery, hashes, err := newRecoveryCodes(10)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, s.query(`UPDATE user_mfa SET totp_ciphertext=pending_ciphertext,totp_nonce=pending_nonce,pending_ciphertext=NULL,pending_nonce=NULL,enabled=true,last_counter=$1,updated_at=CURRENT_TIMESTAMP WHERE user_id=$2 AND pending_ciphertext IS NOT NULL`), counter, userID)
	if err != nil {
		return nil, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return nil, fmt.Errorf("TOTP enrollment changed; start again")
	}
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM mfa_recovery_codes WHERE user_id=$1`), userID); err != nil {
		return nil, err
	}
	for _, hash := range hashes {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO mfa_recovery_codes(user_id,code_hash) VALUES($1,$2)`), userID, hash); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	_ = s.Audit(ctx, userID, "mfa.totp_enabled", remote, map[string]any{"recovery_codes": len(recovery)})
	return recovery, nil
}

// VerifySecondFactor checks a TOTP or recovery code. Failures are counted per
// user: after maxSecondFactorFailures in the risk window every attempt is
// refused (even a correct code), which stops guessing the six-digit code.
func (s *Store) VerifySecondFactor(ctx context.Context, userID, value string) error {
	wait, reservation, rerr := s.reserve(ctx, MFAAttemptKey(userID), "mfa", "", []attemptBudget{
		{`username=$2 AND ip='mfa'`, maxSecondFactorFailures, []any{MFAAttemptKey(userID)}},
	})
	if rerr != nil || wait > 0 {
		return fmt.Errorf("too many failed verification attempts; try again later")
	}
	err := s.verifySecondFactor(ctx, userID, value)
	if err != nil {
		reservation.Fail()
	} else {
		reservation.Release()
	}
	return err
}

const maxSecondFactorFailures = 10

// InternalKeyMark starts every attempt key that the server builds itself (second factor, bearer, per-address MFA).
// Web sign-in names have it stripped, so a submitted username can never land in an internal budget.
const InternalKeyMark = "\x1f"

// MFAAttemptKey is the attempt-table key of one user's second-factor failures.
func MFAAttemptKey(userID string) string { return InternalKeyMark + "mfa:" + userID }

func (s *Store) secondFactorBlocked(ctx context.Context, userID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM login_attempts WHERE username=$1 AND ip='mfa' AND success=false AND occurred_at>$2`), MFAAttemptKey(userID), time.Now().UTC().Add(-riskWindow)).Scan(&n)
	return n >= maxSecondFactorFailures, err
}

func (s *Store) verifySecondFactor(ctx context.Context, userID, value string) error {
	var ciphertext, nonce []byte
	var lastCounter int64
	err := s.db.QueryRowContext(ctx, s.query(`SELECT totp_ciphertext,totp_nonce,last_counter FROM user_mfa WHERE user_id=$1 AND enabled=true`), userID).Scan(&ciphertext, &nonce, &lastCounter)
	if err != nil {
		return fmt.Errorf("invalid verification code")
	}
	secret, decryptErr := s.decryptMFASecret(userID, ciphertext, nonce)
	if decryptErr == nil {
		if counter, valid := mfa.Verify(secret, value, time.Now().UTC()); valid && counter > lastCounter {
			result, updateErr := s.db.ExecContext(ctx, s.query(`UPDATE user_mfa SET last_counter=$1,updated_at=CURRENT_TIMESTAMP WHERE user_id=$2 AND enabled=true AND last_counter<$1`), counter, userID)
			if updateErr == nil {
				if changed, rowsErr := result.RowsAffected(); rowsErr == nil && changed == 1 {
					return nil
				}
			}
		}
	}
	normalized := mfa.NormalizeRecoveryCode(value)
	if normalized == "" {
		return fmt.Errorf("invalid verification code")
	}
	digest := sha256.Sum256([]byte(normalized))
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE mfa_recovery_codes SET used_at=CURRENT_TIMESTAMP WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL`), userID, digest[:])
	if err != nil {
		return fmt.Errorf("invalid verification code")
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return fmt.Errorf("invalid verification code")
	}
	return nil
}

func (s *Store) DisableMFA(ctx context.Context, userID, code, remote string) error {
	if err := s.VerifySecondFactor(ctx, userID, code); err != nil {
		return err
	}
	if err := s.guardLastFactor(ctx, userID, true, 0); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM mfa_recovery_codes WHERE user_id=$1`), userID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM user_mfa WHERE user_id=$1`), userID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	// Tokens minted while the second factor was in force must not outlast it.
	if err = s.revokeUserAPITokens(ctx, userID); err != nil {
		return err
	}
	return s.Audit(ctx, userID, "mfa.disabled", remote, map[string]any{})
}

// CreateMFAChallenge starts the second-factor step of a sign-in. source is how
// the first factor was given; the session opened afterwards records it.
func (s *Store) CreateMFAChallenge(ctx context.Context, userID, next, source string, lifetime time.Duration) (string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(token))
	if source == "" {
		source = "password"
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM mfa_login_challenges WHERE expires_at<=CURRENT_TIMESTAMP`)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO mfa_login_challenges(token_hash,user_id,next_path,expires_at) VALUES($1,$2,$3,$4)`), digest[:], userID, next, time.Now().UTC().Add(lifetime)); err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO mfa_challenge_sources(token_hash,source) VALUES($1,$2)`), digest[:], source); err != nil {
		return "", err
	}
	return token, tx.Commit()
}

// MFAChallengeNext returns the return path of a pending second-factor challenge without consuming it ("" when none or expired).
func (s *Store) MFAChallengeNext(ctx context.Context, token string) string {
	var next string
	digest := sha256.Sum256([]byte(token))
	_ = s.db.QueryRowContext(ctx, s.query(`SELECT next_path FROM mfa_login_challenges WHERE token_hash=$1 AND expires_at>CURRENT_TIMESTAMP`), digest[:]).Scan(&next)
	return next
}

func (s *Store) CompleteMFAChallenge(ctx context.Context, token, code, remote string) (domain.User, string, string, error) {
	var user domain.User
	var next, source string
	digest := sha256.Sum256([]byte(token))
	_ = s.db.QueryRowContext(ctx, s.query(`SELECT source FROM mfa_challenge_sources WHERE token_hash=$1`), digest[:]).Scan(&source)
	if source == "" {
		source = "password"
	}
	err := s.db.QueryRowContext(ctx, s.query(`SELECT u.id,u.username,u.email,u.display_name,u.is_admin,u.active,u.created_at,c.next_path FROM mfa_login_challenges c JOIN users u ON u.id=c.user_id WHERE c.token_hash=$1 AND c.expires_at>CURRENT_TIMESTAMP AND u.active=true`), digest[:]).Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt, &next)
	if err != nil {
		return domain.User{}, "", "", fmt.Errorf("verification challenge expired")
	}
	if err = s.VerifySecondFactor(ctx, user.ID, code); err != nil {
		return domain.User{}, "", "", err
	}
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM mfa_login_challenges WHERE token_hash=$1`), digest[:])
	if err != nil {
		return domain.User{}, "", "", err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return domain.User{}, "", "", fmt.Errorf("verification challenge expired")
	}
	_ = s.Audit(ctx, user.ID, "auth.mfa_verified", remote, map[string]any{})
	return user, next, source, nil
}

func (s *Store) encryptMFASecret(userID string, value []byte) ([]byte, []byte, error) {
	aead, err := s.mfaAEAD()
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return aead.Seal(nil, nonce, value, []byte("nativesso-totp-v1:"+userID)), nonce, nil
}

func (s *Store) decryptMFASecret(userID string, ciphertext, nonce []byte) ([]byte, error) {
	aead, err := s.mfaAEAD()
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("decrypt MFA secret: invalid nonce")
	}
	value, err := aead.Open(nil, nonce, ciphertext, []byte("nativesso-totp-v1:"+userID))
	if err != nil {
		return nil, fmt.Errorf("decrypt MFA secret: %w", err)
	}
	return value, nil
}

func (s *Store) mfaAEAD() (cipher.AEAD, error) {
	if len(s.encryptionKey) != 32 {
		return nil, fmt.Errorf("MFA requires NATIVESSO_ENCRYPTION_KEY with a base64-encoded 32-byte key")
	}
	block, err := aes.NewCipher(s.encryptionKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func newRecoveryCodes(count int) ([]string, [][]byte, error) {
	codes, hashes := make([]string, 0, count), make([][]byte, 0, count)
	for len(codes) < count {
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		compact := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		code := strings.ToLower(compact[0:4] + "-" + compact[4:8] + "-" + compact[8:12] + "-" + compact[12:16])
		digest := sha256.Sum256([]byte(mfa.NormalizeRecoveryCode(code)))
		codes, hashes = append(codes, code), append(hashes, append([]byte(nil), digest[:]...))
	}
	return codes, hashes, nil
}
