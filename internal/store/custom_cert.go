package store

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/saml"
)

// ParseCustomKeyPair validates an operator-supplied PEM certificate and private
// key: the key must be RSA (PKCS#1 or PKCS#8), the certificate must be current,
// and the two must belong together. Chain certificates after the first are ignored.
func ParseCustomKeyPair(certPEM, keyPEM string) (saml.Identity, error) {
	certBlock, _ := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" { return saml.Identity{}, fmt.Errorf("the certificate must be PEM encoded") }
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil { return saml.Identity{}, fmt.Errorf("invalid certificate: %w", err) }
	now := time.Now()
	if now.After(cert.NotAfter) { return saml.Identity{}, fmt.Errorf("the certificate has expired") }
	if now.Before(cert.NotBefore) { return saml.Identity{}, fmt.Errorf("the certificate is not valid yet") }
	key, err := ParseCustomPrivateKey(keyPEM)
	if err != nil { return saml.Identity{}, err }
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.Cmp(key.N) != 0 || pub.E != key.E { return saml.Identity{}, fmt.Errorf("the private key does not match the certificate") }
	return saml.Identity{Key: key, CertDER: certBlock.Bytes}, nil
}

// ParseCustomPrivateKey reads a PEM RSA private key of at least 2048 bits.
func ParseCustomPrivateKey(keyPEM string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(keyPEM)))
	if block == nil { return nil, fmt.Errorf("the private key must be PEM encoded") }
	if strings.Contains(block.Type, "ENCRYPTED") { return nil, fmt.Errorf("encrypted private keys are not supported: remove the passphrase first") }
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil { return nil, fmt.Errorf("invalid private key: %w", err) }
		key = k
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil { return nil, fmt.Errorf("invalid private key: %w", err) }
		k, ok := parsed.(*rsa.PrivateKey)
		if !ok { return nil, fmt.Errorf("only RSA private keys are supported") }
		key = k
	default:
		return nil, fmt.Errorf("unsupported private key type %q", block.Type)
	}
	if key.N.BitLen() < 2048 { return nil, fmt.Errorf("the RSA key must be at least 2048 bits") }
	return key, nil
}

// StageSAMLCustomKey stages an operator-supplied certificate and key as the next
// SAML signing identity, exactly like StageSAMLKey but without generating one.
func (s *Store) StageSAMLCustomKey(ctx context.Context, actorID, certPEM, keyPEM, remote string) error {
	id, err := ParseCustomKeyPair(certPEM, keyPEM)
	if err != nil { return err }
	if _, err = s.SAMLIdentity(ctx); err != nil { return err }
	k, c := pemKeyCert(id)
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_idp_staged(id,private_key_pem,certificate_pem) VALUES(1,$1,$2) ON CONFLICT(id) DO UPDATE SET private_key_pem=excluded.private_key_pem,certificate_pem=excluded.certificate_pem,staged_at=CURRENT_TIMESTAMP`), k, c); err != nil { return err }
	return s.Audit(ctx, actorID, "saml.key_staged", remote, map[string]any{"custom": true, "subject": subjectOf(id.CertDER)})
}

// ImportSigningKey makes an operator-supplied RSA key the OIDC signing key. The
// previous key stays published for the retirement grace period.
func (s *Store) ImportSigningKey(ctx context.Context, actorID, keyPEM, remote string) (string, error) {
	key, err := ParseCustomPrivateKey(keyPEM)
	if err != nil { return "", err }
	kid, err := randomToken(12)
	if err != nil { return "", err }
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO oidc_signing_keys(kid,private_key_pem,created_at) VALUES($1,$2,$3)`), kid, string(encoded), time.Now().UTC().Add(time.Millisecond)); err != nil { return "", err }
	_ = s.Audit(ctx, actorID, "oidc.signing_key_imported", remote, map[string]any{"kid": kid})
	return kid, nil
}

func subjectOf(der []byte) string {
	if cert, err := x509.ParseCertificate(der); err == nil { return cert.Subject.String() }
	return ""
}
