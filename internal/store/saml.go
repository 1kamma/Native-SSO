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

	"nativesso/internal/saml"
)

type SAMLServiceProvider = domain.SAMLServiceProvider

// SAMLIdentity returns the IdP signing identity, creating it on first use.
func (s *Store) SAMLIdentity(ctx context.Context) (saml.Identity, error) {
	read := func() (saml.Identity, error) {
		var keyPEM, certPEM string
		if err := s.db.QueryRowContext(ctx, `SELECT private_key_pem,certificate_pem FROM saml_idp_keys WHERE id=1`).Scan(&keyPEM, &certPEM); err != nil { return saml.Identity{}, err }
		kb, _ := pem.Decode([]byte(keyPEM))
		cb, _ := pem.Decode([]byte(certPEM))
		if kb == nil || cb == nil { return saml.Identity{}, fmt.Errorf("stored SAML identity is corrupt") }
		key, err := x509.ParsePKCS1PrivateKey(kb.Bytes)
		return saml.Identity{Key: key, CertDER: cb.Bytes}, err
	}
	if id, err := read(); err == nil { return id, nil } else if err != sql.ErrNoRows { return saml.Identity{}, err }
	id, err := saml.NewIdentity()
	if err != nil { return saml.Identity{}, err }
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(id.Key)})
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
	return s.Audit(ctx, actorID, "saml_sp.deleted", remote, map[string]any{"sp_id": id})
}

// UserGroupNames lists the names of all groups a user belongs to, including nested ones.
func (s *Store) UserGroupNames(ctx context.Context, userID string) ([]string, error) { return s.userGroupNames(ctx, userID) }
