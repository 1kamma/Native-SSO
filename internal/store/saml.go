package store

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"nativesso/internal/domain"
	"net/url"
	"os"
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
		if err := s.db.QueryRowContext(ctx, `SELECT private_key_pem,certificate_pem FROM saml_idp_keys WHERE id=1`).Scan(&keyPEM, &certPEM); err != nil {
			return saml.Identity{}, err
		}
		cb, _ := pem.Decode([]byte(certPEM))
		if cb == nil {
			return saml.Identity{}, fmt.Errorf("stored SAML identity is corrupt")
		}
		keyPEM, err := s.openSecret("SAML key:1", keyPEM)
		if err != nil {
			return saml.Identity{}, err
		}
		key, err := keys.ParsePrivate(keyPEM)
		if err != nil {
			return saml.Identity{}, fmt.Errorf("stored SAML identity is corrupt: %w", err)
		}
		return saml.Identity{Key: key, CertDER: cb.Bytes}, nil
	}
	if id, err := read(); err == nil {
		return id, nil
	} else if err != sql.ErrNoRows {
		return saml.Identity{}, err
	}
	id, err := saml.NewIdentity()
	if err != nil {
		return saml.Identity{}, err
	}
	keyPEM, err := keys.MarshalPrivate(id.Key)
	if err != nil {
		return saml.Identity{}, err
	}
	keyPEM, err = s.sealSecret("SAML key:1", keyPEM)
	if err != nil {
		return saml.Identity{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.CertDER})
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_idp_keys(id,private_key_pem,certificate_pem) VALUES(1,$1,$2) ON CONFLICT (id) DO NOTHING`), string(keyPEM), string(certPEM)); err != nil {
		return saml.Identity{}, err
	}
	return read() // another process may have won the race; use whatever is stored
}

func validACS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("ACS URL must be an absolute URL without credentials")
	}
	host := u.Hostname()
	if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1")) {
		return fmt.Errorf("ACS URL must use HTTPS (HTTP only for loopback)")
	}
	return nil
}

// CreateSAMLServiceProvider registers a provider. acsURL may hold several URLs
// separated by whitespace; the first is the default.
func (s *Store) CreateSAMLServiceProvider(ctx context.Context, actorID, entityID, name, acsURL, nameIDFormat, remote string) error {
	entityID, name = strings.TrimSpace(entityID), strings.TrimSpace(name)
	if entityID == "" || len(entityID) > 500 || name == "" {
		return fmt.Errorf("entity ID and name are required")
	}
	urls, err := cleanACSURLs(strings.Fields(acsURL))
	if err != nil {
		return err
	}
	if nameIDFormat != "email" && nameIDFormat != "persistent" {
		return fmt.Errorf("name ID format must be email or persistent")
	}
	var existing int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM saml_service_providers WHERE entity_id=$1`), entityID).Scan(&existing); err != nil {
		return err
	}
	if existing > 0 {
		return fmt.Errorf("a service provider with entity ID %s already exists", entityID)
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO saml_service_providers(id,entity_id,name,acs_url,name_id_format) VALUES($1,$2,$3,$4,$5)`), id, entityID, name, urls[0], nameIDFormat); err != nil {
		return err
	}
	if err = s.replaceACSURLs(ctx, tx, id, urls); err != nil {
		return err
	}
	if err = s.restrictNewApp(ctx, tx, domain.AppSAML, id); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "saml_sp.created", remote, map[string]any{"sp_id": id, "entity_id": entityID})
}

func (s *Store) ListSAMLServiceProviders(ctx context.Context) ([]SAMLServiceProvider, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.id,p.entity_id,p.name,p.acs_url,p.name_id_format,p.active,p.created_at,COALESCE(x.slo_url,''),COALESCE(x.signing_cert_pem,'') FROM saml_service_providers p LEFT JOIN saml_sp_security x ON x.sp_id=p.id ORDER BY lower(p.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SAMLServiceProvider
	for rows.Next() {
		var p SAMLServiceProvider
		if err = rows.Scan(&p.ID, &p.EntityID, &p.Name, &p.ACSURL, &p.NameIDFormat, &p.Active, &p.CreatedAt, &p.SLOURL, &p.SigningCertPEM); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		if err = s.loadSAMLExtras(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SAMLServiceProviderByEntityID finds an active provider.
func (s *Store) SAMLServiceProviderByEntityID(ctx context.Context, entityID string) (SAMLServiceProvider, error) {
	var p SAMLServiceProvider
	err := s.db.QueryRowContext(ctx, s.query(`SELECT p.id,p.entity_id,p.name,p.acs_url,p.name_id_format,p.active,p.created_at,COALESCE(x.slo_url,''),COALESCE(x.signing_cert_pem,'') FROM saml_service_providers p LEFT JOIN saml_sp_security x ON x.sp_id=p.id WHERE p.entity_id=$1 AND p.active=true`), entityID).Scan(&p.ID, &p.EntityID, &p.Name, &p.ACSURL, &p.NameIDFormat, &p.Active, &p.CreatedAt, &p.SLOURL, &p.SigningCertPEM)
	if err != nil {
		return p, err
	}
	return p, s.loadSAMLExtras(ctx, &p)
}

// SetSAMLServiceProviderSecurity stores the SP's single-logout endpoint and the
// certificate its requests are signed with. When a certificate is present,
// unsigned or wrongly signed requests from that provider are refused.
func (s *Store) SetSAMLServiceProviderSecurity(ctx context.Context, actorID, id, sloURL, certPEM, remote string) error {
	sloURL, certPEM = strings.TrimSpace(sloURL), strings.TrimSpace(certPEM)
	if sloURL != "" {
		if err := validACS(sloURL); err != nil {
			return fmt.Errorf("single logout URL: %w", err)
		}
	}
	if certPEM != "" {
		block, _ := pem.Decode([]byte(certPEM))
		if block == nil || block.Type != "CERTIFICATE" {
			return fmt.Errorf("the signing certificate must be PEM encoded")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid certificate: %w", err)
		}
		if time.Now().After(cert.NotAfter) {
			return fmt.Errorf("the certificate has expired")
		}
		if err = keys.CheckPublic(cert.PublicKey); err != nil {
			return fmt.Errorf("the signing certificate: %w", err)
		}
	}
	var n int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM saml_service_providers WHERE id=$1`), id).Scan(&n); err != nil || n == 0 {
		return fmt.Errorf("service provider not found")
	}
	existing, gerr := s.SAMLServiceProvider(ctx, id)
	if gerr != nil && !errors.Is(gerr, sql.ErrNoRows) {
		return gerr
	}
	var auditEndpoint func()
	if gerr == nil && (strings.TrimSpace(existing.SLOURL) != sloURL || strings.TrimSpace(existing.SigningCertPEM) != certPEM) {
		var err error
		if auditEndpoint, err = s.requireEndpointChange(ctx, actorID, domain.AppSAML, id, "single logout URL or request-signing certificate", remote); err != nil {
			return err
		}
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO saml_sp_security(sp_id,slo_url,signing_cert_pem) VALUES($1,$2,$3) ON CONFLICT(sp_id) DO UPDATE SET slo_url=excluded.slo_url,signing_cert_pem=excluded.signing_cert_pem`), id, sloURL, certPEM); err != nil {
		return err
	}
	if auditEndpoint != nil {
		auditEndpoint()
	}
	return s.Audit(ctx, actorID, "saml_sp.security_changed", remote, map[string]any{"sp_id": id, "signed_requests_required": certPEM != "", "slo": sloURL != ""})
}

func (s *Store) SetSAMLServiceProviderActive(ctx context.Context, actorID, id string, active bool, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE saml_service_providers SET active=$1 WHERE id=$2`), active, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("service provider not found")
	}
	return s.Audit(ctx, actorID, "saml_sp.status_changed", remote, map[string]any{"sp_id": id, "active": active})
}

func (s *Store) DeleteSAMLServiceProvider(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM saml_service_providers WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("service provider not found")
	}
	if err = s.deleteAppAccess(ctx, s.db, domain.AppSAML, id); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "saml_sp.deleted", remote, map[string]any{"sp_id": id})
}

// UserGroupNames lists the names of all groups a user belongs to, including nested ones.
func (s *Store) UserGroupNames(ctx context.Context, userID string) ([]string, error) {
	return s.userGroupNames(ctx, userID)
}

func pemKeyCert(id saml.Identity) (string, string) {
	keyPEM, _ := keys.MarshalPrivate(id.Key)
	return keyPEM, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.CertDER}))
}

// StageSAMLKey generates the next signing identity (kind: rsa, p256, p384, p521
// or ed25519; empty means rsa) and publishes its certificate in the metadata
// without using it yet, so service providers can import it ahead of time.
// Staging again replaces an earlier staged key.
func (s *Store) StageSAMLKey(ctx context.Context, actorID, kind, remote string) error {
	// Signing keys are the trust root of every application: administrators only.
	if err := s.requireAdminActor(ctx); err != nil {
		return err
	}
	if kind == "" {
		kind = "rsa"
	}
	if _, err := s.SAMLIdentity(ctx); err != nil {
		return err
	}
	id, err := saml.NewIdentityOf(kind)
	if err != nil {
		return err
	}
	keyPEM, certPEM := pemKeyCert(id)
	keyPEM, err = s.sealSecret("SAML key:1", keyPEM)
	if err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO saml_idp_staged(id,private_key_pem,certificate_pem) VALUES(1,$1,$2) ON CONFLICT(id) DO UPDATE SET private_key_pem=excluded.private_key_pem,certificate_pem=excluded.certificate_pem,staged_at=CURRENT_TIMESTAMP`), keyPEM, certPEM); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "saml.key_staged", remote, map[string]any{"generated": true, "type": keys.Describe(id.Key.Public())})
}

// ActivateSAMLKey makes the staged identity the signing identity. The previous
// certificate stays in the metadata for 30 days.
func (s *Store) ActivateSAMLKey(ctx context.Context, actorID, remote string) error {
	// Signing keys are the trust root of every application: administrators only.
	if err := s.requireAdminActor(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var nextKey, nextCert, oldCert string
	if err = tx.QueryRowContext(ctx, `SELECT private_key_pem,certificate_pem FROM saml_idp_staged WHERE id=1`).Scan(&nextKey, &nextCert); err != nil {
		return fmt.Errorf("no staged key: stage a new key first")
	}
	if _, err = s.openSecret("SAML key:1", nextKey); err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, `SELECT certificate_pem FROM saml_idp_keys WHERE id=1`).Scan(&oldCert); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO saml_idp_retired(certificate_pem,retired_at) VALUES($1,$2) ON CONFLICT DO NOTHING`), oldCert, time.Now().UTC()); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`UPDATE saml_idp_keys SET private_key_pem=$1,certificate_pem=$2 WHERE id=1`), nextKey, nextCert); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM saml_idp_staged WHERE id=1`); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "saml.key_activated", remote, map[string]any{})
}

// SAMLExtraCerts returns the DER certificates published besides the signing
// one: the staged key and keys retired within the last 30 days.
func (s *Store) SAMLExtraCerts(ctx context.Context) ([][]byte, error) {
	var out [][]byte
	add := func(pemText string) {
		if b, _ := pem.Decode([]byte(pemText)); b != nil {
			out = append(out, b.Bytes)
		}
	}
	var staged string
	if err := s.db.QueryRowContext(ctx, `SELECT certificate_pem FROM saml_idp_staged WHERE id=1`).Scan(&staged); err == nil {
		add(staged)
	} else if err != sql.ErrNoRows {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT certificate_pem FROM saml_idp_retired WHERE retired_at>$1 ORDER BY retired_at DESC`), time.Now().UTC().AddDate(0, 0, -30))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err = rows.Scan(&p); err != nil {
			return nil, err
		}
		add(p)
	}
	return out, rows.Err()
}

// SAMLKeyStatus reports whether a key is staged, for the admin page.
func (s *Store) SAMLKeyStatus(ctx context.Context) (staged bool, err error) {
	var n int
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM saml_idp_staged`).Scan(&n)
	return n > 0, err
}

// SAMLServiceProvider returns one provider, active or not.
func (s *Store) SAMLServiceProvider(ctx context.Context, id string) (SAMLServiceProvider, error) {
	var p SAMLServiceProvider
	err := s.db.QueryRowContext(ctx, s.query(`SELECT p.id,p.entity_id,p.name,p.acs_url,p.name_id_format,p.active,p.created_at,COALESCE(x.slo_url,''),COALESCE(x.signing_cert_pem,'') FROM saml_service_providers p LEFT JOIN saml_sp_security x ON x.sp_id=p.id WHERE p.id=$1`), id).Scan(&p.ID, &p.EntityID, &p.Name, &p.ACSURL, &p.NameIDFormat, &p.Active, &p.CreatedAt, &p.SLOURL, &p.SigningCertPEM)
	if err != nil {
		return p, err
	}
	return p, s.loadSAMLExtras(ctx, &p)
}

// loadSAMLExtras fills a provider's additional ACS URLs and attribute mappings.
func (s *Store) loadSAMLExtras(ctx context.Context, p *SAMLServiceProvider) error {
	p.ACSURLs = []string{p.ACSURL}
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT verified_only FROM saml_sp_email_policy WHERE sp_id=$1`), p.ID).Scan(&p.VerifiedEmailOnly); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT url FROM saml_sp_acs_urls WHERE sp_id=$1 ORDER BY position`), p.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var u string
		if err = rows.Scan(&u); err != nil {
			rows.Close()
			return err
		}
		if u != p.ACSURL {
			p.ACSURLs = append(p.ACSURLs, u)
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	p.Attributes = nil
	rows, err = s.db.QueryContext(ctx, s.query(`SELECT attribute,source,value FROM saml_attribute_mappings WHERE sp_id=$1 ORDER BY attribute`), p.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var m domain.SAMLAttributeMapping
		if err = rows.Scan(&m.Attribute, &m.Source, &m.Value); err != nil {
			return err
		}
		p.Attributes = append(p.Attributes, m)
	}
	return rows.Err()
}

// cleanACSURLs trims, de-duplicates and validates a list of ACS URLs; the
// first one is the default.
func cleanACSURLs(urls []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			continue
		}
		if err := validACS(u); err != nil {
			return nil, fmt.Errorf("%s: %w", u, err)
		}
		if err := validACSWildcard(u); err != nil {
			return nil, fmt.Errorf("%s: %w", u, err)
		}
		seen[u] = true
		out = append(out, u)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one ACS URL is required")
	}
	if len(out) > 20 {
		return nil, fmt.Errorf("at most 20 ACS URLs are allowed")
	}
	return out, nil
}

// validACSWildcard allows "*" only in the path and query, so a pattern can
// never send assertions to another scheme, host or port.
func validACSWildcard(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("ACS URL must not have a fragment")
	}
	star := strings.Index(raw, "*")
	if star < 0 {
		return nil
	}
	if os.Getenv("NATIVESSO_ALLOW_WILDCARD_ACS") != "true" {
		return fmt.Errorf("register exact ACS URLs, wildcard registration is disabled")
	}
	origin := u.Scheme + "://" + u.Host + "/"
	if strings.Contains(u.Host, "*") || !strings.HasPrefix(raw, origin) || star < len(origin) {
		return fmt.Errorf("a wildcard (*) is allowed only in the path and query, after %s", origin)
	}
	return nil
}

func (s *Store) replaceACSURLs(ctx context.Context, tx *sql.Tx, id string, urls []string) error {
	if _, err := tx.ExecContext(ctx, s.query(`DELETE FROM saml_sp_acs_urls WHERE sp_id=$1`), id); err != nil {
		return err
	}
	for i, u := range urls[1:] {
		if _, err := tx.ExecContext(ctx, s.query(`INSERT INTO saml_sp_acs_urls(sp_id,url,position) VALUES($1,$2,$3)`), id, u, i+1); err != nil {
			return err
		}
	}
	return nil
}

// UpdateSAMLServiceProvider edits a provider's name, entity ID, ACS URLs (the
// first is the default) and NameID format.
func (s *Store) UpdateSAMLServiceProvider(ctx context.Context, actorID, id, entityID, name string, acsURLs []string, nameIDFormat, remote string) error {
	entityID, name = strings.TrimSpace(entityID), strings.TrimSpace(name)
	if entityID == "" || len(entityID) > 500 || name == "" {
		return fmt.Errorf("entity ID and name are required")
	}
	if nameIDFormat != "email" && nameIDFormat != "persistent" {
		return fmt.Errorf("name ID format must be email or persistent")
	}
	urls, err := cleanACSURLs(acsURLs)
	if err != nil {
		return err
	}
	existing, gerr := s.SAMLServiceProvider(ctx, id)
	if gerr != nil && !errors.Is(gerr, sql.ErrNoRows) {
		return gerr
	}
	var auditEndpoint func()
	if gerr == nil && (existing.EntityID != entityID || existing.ACSURL != urls[0] || !sameStrings(existing.ACSURLs, urls)) {
		if auditEndpoint, err = s.requireEndpointChange(ctx, actorID, domain.AppSAML, id, "entity ID or ACS URLs", remote); err != nil {
			return err
		}
	}
	var other int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM saml_service_providers WHERE entity_id=$1 AND id<>$2`), entityID, id).Scan(&other); err != nil {
		return err
	}
	if other > 0 {
		return fmt.Errorf("another service provider already uses entity ID %s", entityID)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, s.query(`UPDATE saml_service_providers SET entity_id=$1,name=$2,acs_url=$3,name_id_format=$4 WHERE id=$5`), entityID, name, urls[0], nameIDFormat, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("service provider not found")
	}
	if err = s.replaceACSURLs(ctx, tx, id, urls); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if auditEndpoint != nil {
		auditEndpoint()
	}
	return s.Audit(ctx, actorID, "saml_sp.updated", remote, map[string]any{"sp_id": id, "entity_id": entityID, "acs_urls": len(urls)})
}

// samlAttributeName accepts a URI or a plain XML-safe name.
func validSAMLAttributeName(name string) bool {
	if name == "" || len(name) > 256 {
		return false
	}
	for _, r := range name {
		if r <= ' ' || r == '"' || r == '<' || r == '>' || r == '&' || r == '\'' || r == 0x7f {
			return false
		}
	}
	return true
}

// SetSAMLAttributeMapping releases a user property to a provider under the
// given attribute name. Once a provider has any mapping, only mapped
// attributes are sent; with none, the default set is sent.
func (s *Store) SetSAMLAttributeMapping(ctx context.Context, actorID, spID, attribute, source, value, remote string) error {
	if err := s.requireDirectoryDataRight(ctx, source); err != nil {
		return err
	}
	attribute, value = strings.TrimSpace(attribute), strings.TrimSpace(value)
	if !validSAMLAttributeName(attribute) {
		return fmt.Errorf("attribute name must be 1-256 characters without spaces or quotes")
	}
	if !claimSources[source] {
		return fmt.Errorf("unknown attribute source")
	}
	value, err := mappingValue(source, value)
	if err != nil {
		return err
	}
	if _, err := s.SAMLServiceProvider(ctx, spID); err != nil {
		return fmt.Errorf("service provider not found")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO saml_attribute_mappings(sp_id,attribute,source,value) VALUES($1,$2,$3,$4) ON CONFLICT(sp_id,attribute) DO UPDATE SET source=excluded.source,value=excluded.value`), spID, attribute, source, value); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "saml_sp.attribute_set", remote, map[string]any{"sp_id": spID, "attribute": attribute, "source": source})
}

// DeleteSAMLAttributeMapping stops releasing an attribute.
func (s *Store) DeleteSAMLAttributeMapping(ctx context.Context, actorID, spID, attribute, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM saml_attribute_mappings WHERE sp_id=$1 AND attribute=$2`), spID, attribute)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("attribute mapping not found")
	}
	return s.Audit(ctx, actorID, "saml_sp.attribute_removed", remote, map[string]any{"sp_id": spID, "attribute": attribute})
}

// SetSAMLServiceProviderVerifiedEmailOnly turns the "release only verified email" option of a provider on or off. When
// on, a user whose address is not verified gets no email attribute and the persistent NameID (FE-5).
func (s *Store) SetSAMLServiceProviderVerifiedEmailOnly(ctx context.Context, actorID, id string, on bool, remote string) error {
	var n int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM saml_service_providers WHERE id=$1`), id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("unknown SAML application")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO saml_sp_email_policy(sp_id,verified_only) VALUES($1,$2) ON CONFLICT(sp_id) DO UPDATE SET verified_only=excluded.verified_only`), id, on); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "saml_sp.email_policy", remote, map[string]any{"sp_id": id, "verified_only": on})
}
