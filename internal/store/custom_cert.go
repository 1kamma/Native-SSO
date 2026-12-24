package store

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/keys"
	"nativesso/internal/saml"
)

// ParseCustomKeyPair validates an operator-supplied PEM certificate and private
// key: the key must be RSA (2048 bits or more), ECDSA (P-256, P-384 or P-521) or
// Ed25519, in PKCS#1, SEC 1 or PKCS#8 form; the certificate must be current and
// carry the matching public key. Chain certificates after the first are ignored.
func ParseCustomKeyPair(certPEM, keyPEM string) (saml.Identity, error) {
	certBlock, _ := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return saml.Identity{}, fmt.Errorf("the certificate must be PEM encoded")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return saml.Identity{}, fmt.Errorf("invalid certificate: %w", err)
	}
	now := time.Now()
	if now.After(cert.NotAfter) {
		return saml.Identity{}, fmt.Errorf("the certificate has expired")
	}
	if now.Before(cert.NotBefore) {
		return saml.Identity{}, fmt.Errorf("the certificate is not valid yet")
	}
	if err = keys.CheckPublic(cert.PublicKey); err != nil {
		return saml.Identity{}, fmt.Errorf("the certificate: %w", err)
	}
	key, err := ParseCustomPrivateKey(keyPEM)
	if err != nil {
		return saml.Identity{}, err
	}
	if !keys.Matches(key, cert.PublicKey) {
		return saml.Identity{}, fmt.Errorf("the private key does not match the certificate")
	}
	return saml.Identity{Key: key, CertDER: certBlock.Bytes}, nil
}

// ParseCustomPrivateKey reads a PEM private key of a supported kind (see ParseCustomKeyPair).
func ParseCustomPrivateKey(keyPEM string) (crypto.Signer, error) { return keys.ParsePrivate(keyPEM) }

// StageSAMLCustomKey stages an operator-supplied certificate and key as the next
// SAML signing identity, exactly like StageSAMLKey but without generating one.
func (s *Store) StageSAMLCustomKey(ctx context.Context, actorID, certPEM, keyPEM, remote string) error {
	// Signing keys are the trust root of every application: administrators only.
	if err := s.requireAdminActor(ctx); err != nil {
		return err
	}
	id, err := ParseCustomKeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if _, err = s.SAMLIdentity(ctx); err != nil {
		return err
	}
	k, c := pemKeyCert(id)
	k, err = s.sealSecret("SAML key:1", k)
	if err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_idp_staged(id,private_key_pem,certificate_pem) VALUES(1,$1,$2) ON CONFLICT(id) DO UPDATE SET private_key_pem=excluded.private_key_pem,certificate_pem=excluded.certificate_pem,staged_at=CURRENT_TIMESTAMP`), k, c); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "saml.key_staged", remote, map[string]any{"custom": true, "subject": subjectOf(id.CertDER), "type": keys.Describe(id.Key.Public())})
}

// ImportSigningKey makes an operator-supplied RSA key the OIDC signing key. The
// previous key stays published for the retirement grace period.
func (s *Store) ImportSigningKey(ctx context.Context, actorID, keyPEM, remote string) (string, error) {
	// Signing keys are the trust root of every application: administrators only.
	if err := s.requireAdminActor(ctx); err != nil {
		return "", err
	}
	key, err := ParseCustomPrivateKey(keyPEM)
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
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_signing_keys(kid,private_key_pem,created_at) VALUES($1,$2,$3)`), kid, encoded, time.Now().UTC().Add(time.Millisecond)); err != nil {
		return "", err
	}
	_ = s.Audit(ctx, actorID, "oidc.signing_key_imported", remote, map[string]any{"kid": kid, "type": keys.Describe(key.Public())})
	return kid, nil
}

func subjectOf(der []byte) string {
	if cert, err := x509.ParseCertificate(der); err == nil {
		return cert.Subject.String()
	}
	return ""
}
