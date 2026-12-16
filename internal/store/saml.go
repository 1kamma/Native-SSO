package store

import (
	"nativesso/internal/domain"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/keys"
	"nativesso/internal/saml"
)

type SAMLServiceProvider = domain.SAMLServiceProvider

// SAMLIdentity returns the IdP signing identity, creating it on first use.
func (s *Store) SAMLIdentity(ctx context.Context) (saml.Identity, error) {
	read := func() (saml.Identity, error) {
		var keyPEM, certPEM string
		if err := s.db.QueryRowContext(ctx, `SELECT private_key_pem,certificate_pem FROM saml_idp_keys WHERE id=1`).Scan(&keyPEM, &certPEM); err != nil { return saml.Identity{}, err }
		cb, _ := pem.Decode([]byte(certPEM))
		if cb == nil { return saml.Identity{}, fmt.Errorf("stored SAML identity is corrupt") }
		key, err := keys.ParsePrivate(keyPEM)
		if err != nil { return saml.Identity{}, fmt.Errorf("stored SAML identity is corrupt: %w", err) }
		return saml.Identity{Key: key, CertDER: cb.Bytes}, nil
	}
	if id, err := read(); err == nil { return id, nil } else if err != sql.ErrNoRows { return saml.Identity{}, err }
	id, err := saml.NewIdentity()
	if err != nil { return saml.Identity{}, err }
	keyPEM, err := keys.MarshalPrivate(id.Key)
	if err != nil { return saml.Identity{}, err }
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.CertDER})
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_idp_keys(id,private_key_pem,certificate_pem) VALUES(1,$1,$2) ON CONFLICT (id) DO NOTHING`), string(keyPEM), string(certPEM)); err != nil { return saml.Identity{}, err }
	return read() // another process may have won the race; use whatever is stored
}

func validACS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil { return fmt.Errorf("ACS URL must be an absolute URL without credentials") }
	host := u.Hostname()
	if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1")) { return fmt.Errorf("ACS URL must use HTTPS (HTTP only for loopback)") }
	return nil
}

func (s *Store) CreateSAMLServiceProvider(ctx context.Context, actorID, entityID, name, acsURL, nameIDFormat, remote string) error {
	entityID, name, acsURL = strings.TrimSpace(entityID), strings.TrimSpace(name), strings.TrimSpace(acsURL)
	if entityID == "" || len(entityID) > 500 || name == "" { return fmt.Errorf("entity ID and name are required") }
	if err := validACS(acsURL); err != nil { return err }
	if nameIDFormat != "email" && nameIDFormat != "persistent" { return fmt.Errorf("name ID format must be email or persistent") }
	id, err := randomUUID()
	if err != nil { return err }
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_service_providers(id,entity_id,name,acs_url,name_id_format) VALUES($1,$2,$3,$4,$5)`), id, entityID, name, acsURL, nameIDFormat); err != nil { return err }
	return s.Audit(ctx, actorID, "saml_sp.created", remote, map[string]any{"sp_id": id, "entity_id": entityID})
}

func (s *Store) ListSAMLServiceProviders(ctx context.Context) ([]SAMLServiceProvider, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.id,p.entity_id,p.name,p.acs_url,p.name_id_format,p.active,p.created_at,COALESCE(x.slo_url,''),COALESCE(x.signing_cert_pem,'') FROM saml_service_providers p LEFT JOIN saml_sp_security x ON x.sp_id=p.id ORDER BY lower(p.name)`)
	if err != nil { return nil, err }
	defer rows.Close()
	var out []SAMLServiceProvider
	for rows.Next() {
		var p SAMLServiceProvider
		if err = rows.Scan(&p.ID, &p.EntityID, &p.Name, &p.ACSURL, &p.NameIDFormat, &p.Active, &p.CreatedAt, &p.SLOURL, &p.SigningCertPEM); err != nil { return nil, err }
		out = append(out, p)
	}
	return out, rows.Err()
}

// SAMLServiceProviderByEntityID finds an active provider.
func (s *Store) SAMLServiceProviderByEntityID(ctx context.Context, entityID string) (SAMLServiceProvider, error) {
	var p SAMLServiceProvider
	err := s.db.QueryRowContext(ctx, s.query(`SELECT p.id,p.entity_id,p.name,p.acs_url,p.name_id_format,p.active,p.created_at,COALESCE(x.slo_url,''),COALESCE(x.signing_cert_pem,'') FROM saml_service_providers p LEFT JOIN saml_sp_security x ON x.sp_id=p.id WHERE p.entity_id=$1 AND p.active=true`), entityID).Scan(&p.ID, &p.EntityID, &p.Name, &p.ACSURL, &p.NameIDFormat, &p.Active, &p.CreatedAt, &p.SLOURL, &p.SigningCertPEM)
	return p, err
}

// SetSAMLServiceProviderSecurity stores the SP's single-logout endpoint and the
// certificate its requests are signed with. When a certificate is present,
// unsigned or wrongly signed requests from that provider are refused.
func (s *Store) SetSAMLServiceProviderSecurity(ctx context.Context, actorID, id, sloURL, certPEM, remote string) error {
	sloURL, certPEM = strings.TrimSpace(sloURL), strings.TrimSpace(certPEM)
	if sloURL != "" { if err := validACS(sloURL); err != nil { return fmt.Errorf("single logout URL: %w", err) } }
	if certPEM != "" {
		block, _ := pem.Decode([]byte(certPEM))
		if block == nil || block.Type != "CERTIFICATE" { return fmt.Errorf("the signing certificate must be PEM encoded") }
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil { return fmt.Errorf("invalid certificate: %w", err) }
		if time.Now().After(cert.NotAfter) { return fmt.Errorf("the certificate has expired") }
		if err = keys.CheckPublic(cert.PublicKey); err != nil { return fmt.Errorf("the signing certificate: %w", err) }
	}
	var n int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM saml_service_providers WHERE id=$1`), id).Scan(&n); err != nil || n == 0 { return fmt.Errorf("service provider not found") }
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO saml_sp_security(sp_id,slo_url,signing_cert_pem) VALUES($1,$2,$3) ON CONFLICT(sp_id) DO UPDATE SET slo_url=excluded.slo_url,signing_cert_pem=excluded.signing_cert_pem`), id, sloURL, certPEM); err != nil { return err }
	return s.Audit(ctx, actorID, "saml_sp.security_changed", remote, map[string]any{"sp_id": id, "signed_requests_required": certPEM != "", "slo": sloURL != ""})
}

func (s *Store) SetSAMLServiceProviderActive(ctx context.Context, actorID, id string, active bool, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE saml_service_providers SET active=$1 WHERE id=$2`), active, id)
	if err != nil { return err }
	if n, _ := result.RowsAffected(); n != 1 { return fmt.Errorf("service provider not found") }
	return s.Audit(ctx, actorID, "saml_sp.status_changed", remote, map[string]any{"sp_id": id, "active": active})
}

func (s *Store) DeleteSAMLServiceProvider(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM saml_service_providers WHERE id=$1`), id)
	if err != nil { return err }
	if n, _ := result.RowsAffected(); n != 1 { return fmt.Errorf("service provider not found") }
	if err = s.deleteAppAccess(ctx, s.db, domain.AppSAML, id); err != nil { return err }
	return s.Audit(ctx, actorID, "saml_sp.deleted", remote, map[string]any{"sp_id": id})
}

// UserGroupNames lists the names of all groups a user belongs to, including nested ones.
func (s *Store) UserGroupNames(ctx context.Context, userID string) ([]string, error) { return s.userGroupNames(ctx, userID) }

func pemKeyCert(id saml.Identity) (string, string) {
	keyPEM, _ := keys.MarshalPrivate(id.Key)
	return keyPEM, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.CertDER}))
}

// StageSAMLKey generates the next signing identity (kind: rsa, p256, p384, p521
// or ed25519; empty means rsa) and publishes its certificate in the metadata
// without using it yet, so service providers can import it ahead of time.
// Staging again replaces an earlier staged key.
func (s *Store) StageSAMLKey(ctx context.Context, actorID, kind, remote string) error {
	if kind == "" { kind = "rsa" }
	if _, err := s.SAMLIdentity(ctx); err != nil { return err }
	id, err := saml.NewIdentityOf(kind)
	if err != nil { return err }
	keyPEM, certPEM := pemKeyCert(id)
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_idp_staged(id,private_key_pem,certificate_pem) VALUES(1,$1,$2) ON CONFLICT(id) DO UPDATE SET private_key_pem=excluded.private_key_pem,certificate_pem=excluded.certificate_pem,staged_at=CURRENT_TIMESTAMP`), keyPEM, certPEM); err != nil { return err }
	return s.Audit(ctx, actorID, "saml.key_staged", remote, map[string]any{"generated": true, "type": keys.Describe(id.Key.Public())})
}

// ActivateSAMLKey makes the staged identity the signing identity. The previous
// certificate stays in the metadata for 30 days.
func (s *Store) ActivateSAMLKey(ctx context.Context, actorID, remote string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return err }
	defer tx.Rollback()
	var nextKey, nextCert, oldCert string
	if err = tx.QueryRowContext(ctx, `SELECT private_key_pem,certificate_pem FROM saml_idp_staged WHERE id=1`).Scan(&nextKey, &nextCert); err != nil { return fmt.Errorf("no staged key: stage a new key first") }
	if err = tx.QueryRowContext(ctx, `SELECT certificate_pem FROM saml_idp_keys WHERE id=1`).Scan(&oldCert); err != nil { return err }
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO saml_idp_retired(certificate_pem,retired_at) VALUES($1,$2) ON CONFLICT DO NOTHING`), oldCert, time.Now().UTC()); err != nil { return err }
	if _, err = tx.ExecContext(ctx, s.query(`UPDATE saml_idp_keys SET private_key_pem=$1,certificate_pem=$2 WHERE id=1`), nextKey, nextCert); err != nil { return err }
	if _, err = tx.ExecContext(ctx, `DELETE FROM saml_idp_staged WHERE id=1`); err != nil { return err }
	if err = tx.Commit(); err != nil { return err }
	return s.Audit(ctx, actorID, "saml.key_activated", remote, map[string]any{})
}

// SAMLExtraCerts returns the DER certificates published besides the signing
// one: the staged key and keys retired within the last 30 days.
func (s *Store) SAMLExtraCerts(ctx context.Context) ([][]byte, error) {
	var out [][]byte
	add := func(pemText string) { if b, _ := pem.Decode([]byte(pemText)); b != nil { out = append(out, b.Bytes) } }
	var staged string
	if err := s.db.QueryRowContext(ctx, `SELECT certificate_pem FROM saml_idp_staged WHERE id=1`).Scan(&staged); err == nil { add(staged) } else if err != sql.ErrNoRows { return nil, err }
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT certificate_pem FROM saml_idp_retired WHERE retired_at>$1 ORDER BY retired_at DESC`), time.Now().UTC().AddDate(0, 0, -30))
	if err != nil { return nil, err }
	defer rows.Close()
	for rows.Next() { var p string; if err = rows.Scan(&p); err != nil { return nil, err }; add(p) }
	return out, rows.Err()
}

// SAMLKeyStatus reports whether a key is staged, for the admin page.
func (s *Store) SAMLKeyStatus(ctx context.Context) (staged bool, err error) {
	var n int
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM saml_idp_staged`).Scan(&n)
	return n > 0, err
}
