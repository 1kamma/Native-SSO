package store

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/keys"
)

// PublicSigningKey is a published OIDC verification key.
type PublicSigningKey struct {
	KID string
	Key crypto.PublicKey
}

// keyRetirementGrace is how long a replaced signing key stays published, so
// tokens signed just before a rotation keep verifying (ID tokens last an hour).
const keyRetirementGrace = 24 * time.Hour

// SigningPublicKeys returns every published key, newest (the signing key) first.
func (s *Store) SigningPublicKeys(ctx context.Context) ([]PublicSigningKey, error) {
	if _, _, err := s.SigningKey(ctx); err != nil { return nil, err } // creates the first key on demand
	rows, err := s.db.QueryContext(ctx, `SELECT kid,private_key_pem FROM oidc_signing_keys WHERE active=true ORDER BY created_at DESC, kid`)
	if err != nil { return nil, err }
	defer rows.Close()
	var out []PublicSigningKey
	for rows.Next() {
		var kid, encoded string
		if err = rows.Scan(&kid, &encoded); err != nil { return nil, err }
		key, perr := keys.ParsePrivate(encoded)
		if perr != nil { continue }
		out = append(out, PublicSigningKey{KID: kid, Key: key.Public()})
	}
	return out, rows.Err()
}

// kindOf names the generator for a key of the same type as pub, so rotation keeps an operator's chosen algorithm.
func kindOf(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P384(): return "p384"
		case elliptic.P521(): return "p521"
		}
		return "p256"
	case ed25519.PublicKey:
		return "ed25519"
	}
	return "rsa"
}

// RotateSigningKey generates a fresh key and makes it the signing key. kind is
// rsa, p256, p384, p521 or ed25519; empty keeps the type of the current key.
// The previous key stays published until PruneRetiredSigningKeys removes it
// after the grace period.
func (s *Store) RotateSigningKey(ctx context.Context, actorID, kind, remote string) (string, error) {
	if kind == "" {
		kind = "rsa"
		if current, _, err := s.readSigningKey(ctx); err == nil { kind = kindOf(current.Public()) }
	}
	key, err := keys.Generate(kind)
	if err != nil { return "", err }
	kid, err := randomToken(12)
	if err != nil { return "", err }
	encoded, err := keys.MarshalPrivate(key)
	if err != nil { return "", err }
	// created_at is set explicitly so the new key is strictly newer than the old one even within one second
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_signing_keys(kid,private_key_pem,created_at) VALUES($1,$2,$3)`), kid, encoded, time.Now().UTC().Add(time.Millisecond)); err != nil { return "", err }
	_ = s.Audit(ctx, actorID, "oidc.signing_key_rotated", remote, map[string]any{"kid": kid, "type": keys.Describe(key.Public())})
	return kid, nil
}

// PruneRetiredSigningKeys deletes keys that were replaced more than the grace
// period ago. The newest key is never removed.
func (s *Store) PruneRetiredSigningKeys(ctx context.Context) (int64, error) {
	var newest time.Time
	var kid string
	if err := s.db.QueryRowContext(ctx, `SELECT kid,created_at FROM oidc_signing_keys WHERE active=true ORDER BY created_at DESC LIMIT 1`).Scan(&kid, &newest); err != nil { return 0, nil }
	// A key is retired once a newer one exists; it may go once that newer key is older than the grace period.
	if time.Since(newest) < keyRetirementGrace { return 0, nil }
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM oidc_signing_keys WHERE kid<>$1`), kid)
	if err != nil { return 0, err }
	return result.RowsAffected()
}

func (s *Store) runKeyRotation(ctx context.Context, maxAgeDays int) (string, error) {
	pruned, err := s.PruneRetiredSigningKeys(ctx)
	if err != nil { return "", err }
	var newest time.Time
	if err = s.db.QueryRowContext(ctx, `SELECT created_at FROM oidc_signing_keys WHERE active=true ORDER BY created_at DESC LIMIT 1`).Scan(&newest); err != nil {
		return fmt.Sprintf("no signing key yet; pruned %d", pruned), nil
	}
	if time.Since(newest) < time.Duration(maxAgeDays)*24*time.Hour { return fmt.Sprintf("signing key is %d days old; pruned %d retired keys", int(time.Since(newest).Hours()/24), pruned), nil }
	kid, err := s.RotateSigningKey(ctx, "", "", "task")
	if err != nil { return "", err }
	return fmt.Sprintf("rotated to key %s; pruned %d retired keys", kid, pruned), nil
}

// RotateEncryptionKey re-encrypts every secret protected by the configured
// encryption key (TOTP secrets, including pending enrollments) under newKey,
// atomically. Afterwards the operator must switch NATIVESSO_ENCRYPTION_KEY to
// newKey everywhere. It returns the number of secrets re-encrypted.
func (s *Store) RotateEncryptionKey(ctx context.Context, newKey []byte) (int, error) {
	if len(newKey) != 32 { return 0, fmt.Errorf("the new key must be 32 bytes") }
	next := &Store{encryptionKey: newKey}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return 0, err }
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT user_id,totp_ciphertext,totp_nonce,pending_ciphertext,pending_nonce FROM user_mfa`)
	if err != nil { return 0, err }
	type row struct{ user string; tc, tn, pc, pn []byte }
	var all []row
	for rows.Next() { var r row; if err = rows.Scan(&r.user, &r.tc, &r.tn, &r.pc, &r.pn); err != nil { rows.Close(); return 0, err }; all = append(all, r) }
	rows.Close()
	count := 0
	reencrypt := func(user string, ct, nonce []byte) ([]byte, []byte, error) {
		if len(ct) == 0 { return nil, nil, nil }
		plain, err := s.decryptMFASecret(user, ct, nonce)
		if err != nil { return nil, nil, fmt.Errorf("user %s: %w (is NATIVESSO_ENCRYPTION_KEY the current key?)", user, err) }
		count++
		return next.encryptMFASecret(user, plain)
	}
	for _, r := range all {
		tc, tn, err := reencrypt(r.user, r.tc, r.tn)
		if err != nil { return 0, err }
		pc, pn, err := reencrypt(r.user, r.pc, r.pn)
		if err != nil { return 0, err }
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE user_mfa SET totp_ciphertext=$1,totp_nonce=$2,pending_ciphertext=$3,pending_nonce=$4 WHERE user_id=$5`), tc, tn, pc, pn, r.user); err != nil { return 0, err }
	}
	var smtpPassword string
	if err = tx.QueryRowContext(ctx, `SELECT password FROM smtp_settings WHERE id=1`).Scan(&smtpPassword); err != nil && !errors.Is(err, sql.ErrNoRows) { return 0, err }
	if strings.HasPrefix(smtpPassword, sealedPrefix) {
		plain, openErr := s.openSecret("SMTP password", smtpPassword)
		if openErr != nil { return 0, openErr }
		sealed, sealErr := next.sealSecret("SMTP password", plain)
		if sealErr != nil { return 0, sealErr }
		if _, err = tx.ExecContext(ctx, s.query(`UPDATE smtp_settings SET password=$1 WHERE id=1`), sealed); err != nil { return 0, err }
		count++
	}
	if err = tx.Commit(); err != nil { return 0, err }
	_ = s.Audit(ctx, "", "security.encryption_key_rotated", "cli", map[string]any{"secrets": count})
	return count, nil
}
