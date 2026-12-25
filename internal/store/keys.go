package store

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"fmt"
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
	if _, _, err := s.SigningKey(ctx); err != nil {
		return nil, err
	} // creates the first key on demand
	rows, err := s.db.QueryContext(ctx, `SELECT kid,private_key_pem,created_at FROM oidc_signing_keys WHERE active=true ORDER BY created_at DESC, kid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PublicSigningKey
	var successor time.Time
	for rows.Next() {
		var kid, encoded string
		var created time.Time
		if err = rows.Scan(&kid, &encoded, &created); err != nil {
			return nil, err
		}
		if !successor.IsZero() && time.Since(successor) >= keyRetirementGrace {
			break
		}
		successor = created
		encoded, err = s.openSecret("OIDC key:"+kid, encoded)
		if err != nil {
			return nil, err
		}
		key, perr := keys.ParsePrivate(encoded)
		if perr != nil {
			return nil, perr
		}
		out = append(out, PublicSigningKey{KID: kid, Key: key.Public()})
	}
	return out, rows.Err()
}

// kindOf names the generator for a key of the same type as pub, so rotation keeps an operator's chosen algorithm.
func kindOf(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P384():
			return "p384"
		case elliptic.P521():
			return "p521"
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
	// Signing keys are the trust root of every application: administrators only.
	if err := s.requireAdminActor(ctx); err != nil {
		return "", err
	}
	if kind == "" {
		kind = "rsa"
		if current, _, err := s.readSigningKey(ctx); err == nil {
			kind = kindOf(current.Public())
		}
	}
	key, err := keys.Generate(kind)
	if err != nil {
		return "", err
	}
	kid, err := randomToken(12)
	if err != nil {
		return "", err
	}
	encoded, err := keys.MarshalPrivate(key)
	if err == nil {
		encoded, err = s.sealSecret("OIDC key:"+kid, encoded)
	}
	if err != nil {
		return "", err
	}
	// created_at is set explicitly so the new key is strictly newer than the old one even within one second
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_signing_keys(kid,private_key_pem,created_at) VALUES($1,$2,$3)`), kid, encoded, time.Now().UTC().Add(time.Millisecond)); err != nil {
		return "", err
	}
	_ = s.Audit(ctx, actorID, "oidc.signing_key_rotated", remote, map[string]any{"kid": kid, "type": keys.Describe(key.Public())})
	return kid, nil
}

// PruneRetiredSigningKeys deletes keys that were replaced more than the grace
// period ago. The newest key is never removed.
func (s *Store) PruneRetiredSigningKeys(ctx context.Context) (int64, error) {
	// The next key's creation time is the retirement time for its predecessor.
	// One statement prevents a concurrent rotation from deleting a new key.
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM oidc_signing_keys WHERE kid IN (
 SELECT kid FROM (SELECT kid,lag(created_at) OVER (ORDER BY created_at DESC,kid) AS retired_at FROM oidc_signing_keys WHERE active=true) k
 WHERE retired_at <= $1)`), time.Now().UTC().Add(-keyRetirementGrace))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// PurgeRetiredSigningKeys is the emergency step after a signing-key compromise (CR-3): it drops every OIDC signing key
// except the newest from the database (so JWKS stops publishing them at once, instead of after the 24-hour grace) and
// deletes every retired SAML certificate (so metadata stops advertising them instead of after 30 days). Rotate first;
// the key that is current when this runs is kept. It returns the number of OIDC keys and SAML certificates removed.
func (s *Store) PurgeRetiredSigningKeys(ctx context.Context, actorID, remote string) (oidc, saml int64, err error) {
	if err = s.requireAdminActor(ctx); err != nil {
		return 0, 0, err
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM oidc_signing_keys WHERE kid NOT IN (SELECT kid FROM oidc_signing_keys WHERE active=true ORDER BY created_at DESC, kid LIMIT 1)`)
	if err != nil {
		return 0, 0, err
	}
	oidc, _ = result.RowsAffected()
	result, err = s.db.ExecContext(ctx, `DELETE FROM saml_idp_retired`)
	if err != nil {
		return oidc, 0, err
	}
	saml, _ = result.RowsAffected()
	return oidc, saml, s.Audit(ctx, actorID, "keys.retired_purged", remote, map[string]any{"oidc_keys": oidc, "saml_certificates": saml})
}

func (s *Store) runKeyRotation(ctx context.Context, maxAgeDays int) (string, error) {
	pruned, err := s.PruneRetiredSigningKeys(ctx)
	if err != nil {
		return "", err
	}
	var newest time.Time
	if err = s.db.QueryRowContext(ctx, `SELECT created_at FROM oidc_signing_keys WHERE active=true ORDER BY created_at DESC LIMIT 1`).Scan(&newest); err != nil {
		return fmt.Sprintf("no signing key yet; pruned %d", pruned), nil
	}
	if time.Since(newest) < time.Duration(maxAgeDays)*24*time.Hour {
		return fmt.Sprintf("signing key is %d days old; pruned %d retired keys", int(time.Since(newest).Hours()/24), pruned), nil
	}
	kid, err := s.RotateSigningKey(ctx, "", "", "task")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("rotated to key %s; pruned %d retired keys", kid, pruned), nil
}
