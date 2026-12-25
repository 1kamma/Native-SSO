package store

import (
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/pki"
)

// ErrPKIForbidden marks workflow violations such as approving one's own request.
var ErrPKIForbidden = errors.New("not permitted")

// ---------------------------------------------------------------- CA keys

// CAParams describes a new CA. ParentID empty creates a self-signed root.
type CAParams struct {
	Name, ParentID string
	Subject        pki.Subject
	Algo           string
	ValidityDays   int
	PathLen        int
	Backend        string // "software" (encrypted in the database), "file" or "external"
	ExternalURL    string // external backend: base URL of the signing service
	ExternalToken  string // external backend: bearer token for it
	KeyPath        string // for the file backend: where the new key is written (must not exist)
}

func (s *Store) caURLs(id string) pki.URLs {
	if s.publicBaseURL == "" {
		return pki.URLs{}
	}
	return pki.URLs{CRL: s.publicBaseURL + "/pki/crl/" + id + ".crl", OCSP: s.publicBaseURL + "/pki/ocsp/" + id, Issuer: s.publicBaseURL + "/pki/ca/" + id + ".crt"}
}

// CA key material is sealed like every other secret (sealed:v2, a subkey per kind, the key id), with a kind of its own for
// each use so that a ciphertext made for one cannot be moved into another place: the CA's key in the database, its key
// file, and the token of its external signing service. Older values (a bare base64 blob whose associated data was the CA
// id, the same for all three) are still read, and are rewritten by a key rotation or protect-secrets.
func (s *Store) sealCA(kind, id string, data []byte) (string, error) {
	if len(s.encryptionKey) != 32 {
		return "", fmt.Errorf("CA keys are encrypted with NATIVESSO_ENCRYPTION_KEY, which is not configured")
	}
	return s.sealSecret(kind+":"+id, string(data))
}

func (s *Store) openCA(kind, id, stored string) ([]byte, error) {
	if len(s.encryptionKey) != 32 {
		return nil, fmt.Errorf("NATIVESSO_ENCRYPTION_KEY is required to use CA keys")
	}
	if strings.HasPrefix(stored, sealedPrefix) {
		plain, err := s.openSecret(kind+":"+id, stored)
		return []byte(plain), err
	}
	raw, err := base64.StdEncoding.DecodeString(stored) // the older format
	if err != nil {
		return nil, err
	}
	aead, err := gcmFor(s.encryptionKey)
	if err != nil {
		return nil, err
	}
	if len(raw) < aead.NonceSize() {
		return nil, fmt.Errorf("corrupt CA key")
	}
	return aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte("nativesso-pki-ca:"+id))
}

func (s *Store) sealCAKey(id string, keyPEM []byte) (string, error) {
	return s.sealCA("CA key", id, keyPEM)
}
func (s *Store) openCAKey(id, sealed string) ([]byte, error) { return s.openCA("CA key", id, sealed) }
func (s *Store) sealCAToken(id string, token []byte) (string, error) {
	return s.sealCA("CA token", id, token)
}
func (s *Store) openCAToken(id, sealed string) ([]byte, error) {
	return s.openCA("CA token", id, sealed)
}

type caRow struct {
	domain.PKICA
	keyData  string
	extToken string
	crlNum   int64
}

func (s *Store) loadCARow(ctx context.Context, id string) (caRow, error) {
	var r caRow
	var extURL, extToken string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT c.id,c.name,c.parent_id,COALESCE(p.name,''),c.subject,c.key_backend,c.status,c.cert_pem,c.not_after,c.key_data,c.crl_number,COALESCE(e.url,''),COALESCE(e.token_sealed,'') FROM pki_cas c LEFT JOIN pki_cas p ON p.id=c.parent_id LEFT JOIN pki_ca_external e ON e.ca_id=c.id WHERE c.id=$1`), id).
		Scan(&r.ID, &r.Name, &r.ParentID, &r.ParentName, &r.Subject, &r.Backend, &r.Status, &r.CertPEM, &r.NotAfter, &r.keyData, &r.crlNum, &extURL, &extToken)
	if err == sql.ErrNoRows {
		return r, fmt.Errorf("certificate authority not found")
	}
	if extURL != "" {
		r.Backend, r.keyData, r.extToken = "external", extURL, extToken
	}
	return r, err
}

// signerCA loads a CA together with its private key.
func (s *Store) signerCA(ctx context.Context, id string) (*pki.CA, caRow, error) {
	row, err := s.loadCARow(ctx, id)
	if err != nil {
		return nil, row, err
	}
	cert, err := pki.ParseCertPEM(row.CertPEM)
	if err != nil {
		return nil, row, err
	}
	var keyPEM []byte
	switch row.Backend {
	case "software":
		keyPEM, err = s.openCAKey(id, row.keyData)
	case "file":
		keyPEM, err = s.readCAKeyFile(id, row.keyData)
	case "external":
		var token []byte
		if token, err = s.openCAToken(id, row.extToken); err != nil {
			return nil, row, fmt.Errorf("CA %q signing token: %w", row.Name, err)
		}
		signer, serr := pki.NewExternalSigner(ctx, row.keyData, string(token))
		if serr != nil {
			return nil, row, fmt.Errorf("CA %q: %w", row.Name, serr)
		}
		cert, cerr := pki.ParseCertPEM(row.CertPEM)
		if cerr != nil {
			return nil, row, cerr
		}
		if !samePublicKey(signer, cert) {
			return nil, row, fmt.Errorf("CA %q: the signing service's key does not match the certificate", row.Name)
		}
		return &pki.CA{Cert: cert, Signer: signer, URLs: s.caURLs(id)}, row, nil
	default:
		err = fmt.Errorf("unsupported key backend %q", row.Backend)
	}
	if err != nil {
		return nil, row, fmt.Errorf("CA %q key: %w", row.Name, err)
	}
	signer, err := pki.ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, row, err
	}
	if !samePublicKey(signer, cert) {
		return nil, row, fmt.Errorf("CA %q: the key does not match the certificate", row.Name)
	}
	return &pki.CA{Cert: cert, Signer: signer, URLs: s.caURLs(id)}, row, nil
}

func samePublicKey(signer crypto.Signer, cert *x509.Certificate) bool {
	a, err1 := x509.MarshalPKIXPublicKey(signer.Public())
	b, err2 := x509.MarshalPKIXPublicKey(cert.PublicKey)
	return err1 == nil && err2 == nil && string(a) == string(b)
}

// CreateCA generates a key and a root or intermediate CA certificate. The
// "file" backend writes the key to KeyPath with mode 0600, which suits offline
// roots whose key lives on removable media; PKCS#11 and external signers are
// not implemented.
func (s *Store) CreateCA(ctx context.Context, actorID string, p CAParams, remote string) (string, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || len(p.Name) > 100 {
		return "", fmt.Errorf("name must contain 1 to 100 characters")
	}
	if p.Backend == "" {
		p.Backend = "software"
	}
	if p.Backend != "software" && p.Backend != "file" && p.Backend != "external" {
		return "", fmt.Errorf("key backend %q is not supported (software, file or external)", p.Backend)
	}
	if p.Algo == "" {
		p.Algo = pki.AlgoP384
	}
	id, err := randomUUID()
	if err != nil {
		return "", err
	}
	var parent *pki.CA
	if p.ParentID != "" {
		var prow caRow
		if parent, prow, err = s.signerCA(ctx, p.ParentID); err != nil {
			return "", err
		}
		if prow.Status != "active" {
			return "", fmt.Errorf("the parent CA is retired")
		}
		if revoked, rerr := s.caChainRevoked(ctx, p.ParentID); rerr != nil {
			return "", rerr
		} else if revoked {
			return "", fmt.Errorf("the parent CA, or a CA above it, is revoked")
		}
	}
	var key crypto.Signer
	if p.Backend == "external" {
		if len(s.encryptionKey) != 32 {
			return "", fmt.Errorf("the signing-service token is stored encrypted, which needs NATIVESSO_ENCRYPTION_KEY")
		}
		if key, err = pki.NewExternalSigner(ctx, p.ExternalURL, p.ExternalToken); err != nil {
			return "", err
		}
	} else if key, err = pki.GenerateKey(p.Algo); err != nil {
		return "", err
	}
	der, err := pki.CreateCA(pki.CASpec{Subject: p.Subject, ValidityDays: p.ValidityDays, PathLen: p.PathLen}, key, parent, time.Now())
	if err != nil {
		return "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", fmt.Errorf("the generated CA certificate is invalid: %w", err)
	}
	var keyPEM []byte
	if p.Backend != "external" {
		if keyPEM, err = pki.MarshalKeyPEM(key); err != nil {
			return "", err
		}
	}
	keyData := ""
	if p.Backend == "external" {
		// the table constraint allows only software/file, so external CAs are marked through pki_ca_external
		p.Backend = "software"
	} else if p.Backend == "software" {
		if keyData, err = s.sealCAKey(id, keyPEM); err != nil {
			return "", err
		}
	} else {
		if strings.TrimSpace(p.KeyPath) == "" {
			return "", fmt.Errorf("the file backend needs a key path")
		}
		confined, cerr := confineKeyPath(p.KeyPath)
		if cerr != nil {
			return "", cerr
		}
		p.KeyPath = confined
		// The file holds the key sealed with the encryption key, like a software CA's key in the database, so a copy of the
		// file (a backup, a stolen disk) is useless without NATIVESSO_ENCRYPTION_KEY.
		sealedFile, serr := s.sealCAKeyFile(id, keyPEM)
		if serr != nil {
			return "", serr
		}
		f, ferr := os.OpenFile(p.KeyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if ferr != nil {
			return "", fmt.Errorf("write the CA key: %w", ferr)
		}
		if _, err = f.Write(sealedFile); err != nil {
			f.Close()
			os.Remove(p.KeyPath)
			return "", err
		}
		if err = f.Close(); err != nil {
			return "", err
		}
		keyData = p.KeyPath
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO pki_cas(id,name,parent_id,subject,cert_pem,key_backend,key_data,not_after) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`), id, p.Name, p.ParentID, cert.Subject.String(), pki.CertPEM(der), p.Backend, keyData, cert.NotAfter.UTC()); err != nil {
		if p.Backend == "file" {
			os.Remove(p.KeyPath)
		}
		return "", err
	}
	if p.ExternalURL != "" && p.Backend == "software" && keyData == "" {
		sealed, serr := s.sealCAToken(id, []byte(p.ExternalToken))
		if serr == nil {
			_, serr = s.db.ExecContext(ctx, s.query(`INSERT INTO pki_ca_external(ca_id,url,token_sealed) VALUES($1,$2,$3)`), id, strings.TrimRight(strings.TrimSpace(p.ExternalURL), "/"), sealed)
		}
		if serr != nil {
			s.db.ExecContext(ctx, s.query(`DELETE FROM pki_cas WHERE id=$1`), id)
			return "", serr
		}
	}
	_ = s.Audit(ctx, actorID, "pki.ca_created", remote, map[string]any{"ca_id": id, "name": p.Name, "parent_id": p.ParentID, "backend": p.Backend, "subject": cert.Subject.String()})
	return id, nil
}

func (s *Store) ListCAs(ctx context.Context) ([]domain.PKICA, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id,c.name,c.parent_id,COALESCE(p.name,''),c.subject,CASE WHEN e.ca_id IS NULL THEN c.key_backend ELSE 'external' END,c.status,c.not_after FROM pki_cas c LEFT JOIN pki_cas p ON p.id=c.parent_id LEFT JOIN pki_ca_external e ON e.ca_id=c.id ORDER BY c.parent_id<>'',lower(c.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PKICA
	for rows.Next() {
		var c domain.PKICA
		if err = rows.Scan(&c.ID, &c.Name, &c.ParentID, &c.ParentName, &c.Subject, &c.Backend, &c.Status, &c.NotAfter); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) SetCAStatus(ctx context.Context, actorID, id, status, remote string) error {
	// "revoked:<reason>" revokes a subordinate CA's certificate (see RevokeCA); it cannot be undone.
	if plain, reason := parseCAStatus(status); plain == "revoked" {
		return s.RevokeCA(ctx, actorID, id, reason, remote)
	}
	if status != "active" && status != "retired" {
		return fmt.Errorf("invalid status")
	}
	if status == "active" {
		if revoked, err := s.caChainRevoked(ctx, id); err != nil {
			return err
		} else if revoked {
			return fmt.Errorf("the CA, or a CA above it, is revoked and cannot be reactivated")
		}
	}
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE pki_cas SET status=$1 WHERE id=$2`), status, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("certificate authority not found")
	}
	return s.Audit(ctx, actorID, "pki.ca_status_changed", remote, map[string]any{"ca_id": id, "status": status})
}

// CACertPEM returns the CA certificate.
func (s *Store) CACertPEM(ctx context.Context, id string) (string, error) {
	r, err := s.loadCARow(ctx, id)
	return r.CertPEM, err
}

// CAChainPEM returns the CA certificate followed by its issuers up to the root.
func (s *Store) CAChainPEM(ctx context.Context, id string) (string, error) {
	var out strings.Builder
	for depth := 0; id != "" && depth < 10; depth++ {
		r, err := s.loadCARow(ctx, id)
		if err != nil {
			return "", err
		}
		out.WriteString(r.CertPEM)
		id = r.ParentID
	}
	return out.String(), nil
}

// TrustBundlePEM returns the certificates of every active root, ready to
// install as a trust store. Subordinate CAs are delivered in chains instead.
func (s *Store) TrustBundlePEM(ctx context.Context) (string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cert_pem FROM pki_cas WHERE parent_id='' AND status='active' ORDER BY lower(name)`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var out strings.Builder
	for rows.Next() {
		var p string
		if err = rows.Scan(&p); err != nil {
			return "", err
		}
		out.WriteString(p)
	}
	return out.String(), rows.Err()
}

// ---------------------------------------------------------------- registry and profiles

func (s *Store) CreateOIDDef(ctx context.Context, actorID string, d domain.PKIOIDDef, remote string) error {
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" || len(d.Name) > 100 {
		return fmt.Errorf("name must contain 1 to 100 characters")
	}
	if _, err := pki.ParseOID(d.OID); err != nil {
		return err
	}
	if pki.ReservedOID(d.OID) {
		return fmt.Errorf("extension %s is set by the issuing CA and cannot be defined", d.OID)
	}
	known := false
	for _, t := range pki.ValueTypes {
		if t == d.ValueType {
			known = true
		}
	}
	if !known {
		return fmt.Errorf("unsupported value type %q", d.ValueType)
	}
	if d.DefaultValue != "" {
		if _, err := pki.EncodeExtension(pki.ExtensionSpec{OID: d.OID, ValueType: d.ValueType, Value: d.DefaultValue}); err != nil {
			return fmt.Errorf("default value: %w", err)
		}
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO pki_oid_defs(id,oid,name,description,value_type,default_value,critical) VALUES($1,$2,$3,$4,$5,$6,$7)`), id, strings.TrimSpace(d.OID), d.Name, d.Description, d.ValueType, d.DefaultValue, d.Critical); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "pki.oid_defined", remote, map[string]any{"oid": d.OID, "name": d.Name})
}

func (s *Store) ListOIDDefs(ctx context.Context) ([]domain.PKIOIDDef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,oid,name,description,value_type,default_value,critical FROM pki_oid_defs ORDER BY oid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PKIOIDDef
	for rows.Next() {
		var d domain.PKIOIDDef
		if err = rows.Scan(&d.ID, &d.OID, &d.Name, &d.Description, &d.ValueType, &d.DefaultValue, &d.Critical); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) DeleteOIDDef(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM pki_oid_defs WHERE id=$1`), id)
	if err != nil {
		return fmt.Errorf("the definition is used by a profile and cannot be deleted")
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("definition not found")
	}
	return s.Audit(ctx, actorID, "pki.oid_deleted", remote, map[string]any{"oid_def_id": id})
}

type profileDef struct {
	KeyUsage, ExtKeyUsage, AllowedSANTypes, AllowedKeyAlgos []string
	MaxValidityDays, DefaultDays, MinRSABits                int
	RequireSAN, RequireCN                                   bool
	// Profiles stored before these existed have neither: no name limit, any CA.
	NameRules []string `json:",omitempty"`
	CAIDs     []string `json:",omitempty"`
}

// cleanLines trims a list and drops blanks and duplicates.
func cleanLines(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		for _, line := range strings.Split(v, "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !seen[strings.ToLower(line)] {
				seen[strings.ToLower(line)] = true
				out = append(out, line)
			}
		}
	}
	return out
}

// profileAllowsCA refuses a CA that a profile is not bound to. A profile with no CAs may be issued by any.
func profileAllowsCA(p domain.PKIProfile, caID string) error {
	if len(p.CAIDs) == 0 {
		return nil
	}
	for _, id := range p.CAIDs {
		if id == caID {
			return nil
		}
	}
	return fmt.Errorf("the profile %q may not be issued by that certificate authority", p.Name)
}

func (s *Store) CreateProfile(ctx context.Context, actorID string, p domain.PKIProfile, remote string) error {
	p.NameRules, p.CAIDs = cleanLines(p.NameRules), cleanLines(p.CAIDs)
	core := pki.Profile{Name: p.Name, KeyUsage: p.KeyUsage, ExtKeyUsage: p.ExtKeyUsage, MaxValidityDays: p.MaxValidityDays, DefaultDays: p.DefaultDays, AllowedSANTypes: p.AllowedSANTypes, RequireSAN: p.RequireSAN, RequireCN: p.RequireCN, AllowedKeyAlgos: p.AllowedKeyAlgos, MinRSABits: p.MinRSABits, NameRules: p.NameRules}
	if err := core.Validate(); err != nil {
		return err
	}
	for _, caID := range p.CAIDs {
		if _, err := s.loadCARow(ctx, caID); err != nil {
			return fmt.Errorf("the profile names a certificate authority that does not exist")
		}
	}
	exts := map[string]domain.PKIProfileExtension{}
	for _, e := range p.Extensions {
		var d domain.PKIOIDDef
		if err := s.db.QueryRowContext(ctx, s.query(`SELECT id,oid,value_type,default_value FROM pki_oid_defs WHERE id=$1`), e.OIDDefID).Scan(&d.ID, &d.OID, &d.ValueType, &d.DefaultValue); err != nil {
			return fmt.Errorf("unknown extension definition")
		}
		if pki.ReservedOID(d.OID) {
			return fmt.Errorf("extension %s is set by the issuing CA and cannot be overridden", d.OID)
		}
		value := e.Value
		if value == "" {
			value = d.DefaultValue
		}
		if _, err := pki.EncodeExtension(pki.ExtensionSpec{OID: d.OID, ValueType: d.ValueType, Value: value, Critical: e.Critical}); err != nil {
			return fmt.Errorf("extension %s: %w", d.OID, err)
		}
		exts[d.ID] = e
	}
	def, _ := json.Marshal(profileDef{KeyUsage: core.KeyUsage, ExtKeyUsage: core.ExtKeyUsage, AllowedSANTypes: core.AllowedSANTypes, AllowedKeyAlgos: core.AllowedKeyAlgos, MaxValidityDays: core.MaxValidityDays, DefaultDays: core.DefaultDays, MinRSABits: core.MinRSABits, RequireSAN: core.RequireSAN, RequireCN: core.RequireCN, NameRules: p.NameRules, CAIDs: p.CAIDs})
	id, err := randomUUID()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO pki_profiles(id,name,definition) VALUES($1,$2,$3)`), id, strings.TrimSpace(p.Name), string(def)); err != nil {
		return err
	}
	for defID, e := range exts {
		if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO pki_profile_extensions(profile_id,oid_def_id,value,critical) VALUES($1,$2,$3,$4)`), id, defID, e.Value, e.Critical); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "pki.profile_created", remote, map[string]any{"profile_id": id, "name": p.Name})
}

func (s *Store) loadProfile(ctx context.Context, id string) (domain.PKIProfile, error) {
	var p domain.PKIProfile
	var def string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,definition FROM pki_profiles WHERE id=$1`), id).Scan(&p.ID, &p.Name, &def); err != nil {
		return p, fmt.Errorf("profile not found")
	}
	var d profileDef
	if err := json.Unmarshal([]byte(def), &d); err != nil {
		return p, err
	}
	p.KeyUsage, p.ExtKeyUsage, p.AllowedSANTypes, p.AllowedKeyAlgos = d.KeyUsage, d.ExtKeyUsage, d.AllowedSANTypes, d.AllowedKeyAlgos
	p.MaxValidityDays, p.DefaultDays, p.MinRSABits, p.RequireSAN, p.RequireCN = d.MaxValidityDays, d.DefaultDays, d.MinRSABits, d.RequireSAN, d.RequireCN
	p.NameRules, p.CAIDs = d.NameRules, d.CAIDs
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT e.oid_def_id,o.name,o.oid,CASE WHEN e.value<>'' THEN e.value ELSE o.default_value END,e.critical FROM pki_profile_extensions e JOIN pki_oid_defs o ON o.id=e.oid_def_id WHERE e.profile_id=$1 ORDER BY o.oid`), id)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var e domain.PKIProfileExtension
		if err = rows.Scan(&e.OIDDefID, &e.Name, &e.OID, &e.Value, &e.Critical); err != nil {
			return p, err
		}
		p.Extensions = append(p.Extensions, e)
	}
	return p, rows.Err()
}

func (s *Store) ListProfiles(ctx context.Context) ([]domain.PKIProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM pki_profiles ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	var out []domain.PKIProfile
	for _, id := range ids {
		p, err := s.loadProfile(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func toPKIProfile(p domain.PKIProfile) pki.Profile {
	out := pki.Profile{Name: p.Name, KeyUsage: p.KeyUsage, ExtKeyUsage: p.ExtKeyUsage, MaxValidityDays: p.MaxValidityDays, DefaultDays: p.DefaultDays, AllowedSANTypes: p.AllowedSANTypes, RequireSAN: p.RequireSAN, RequireCN: p.RequireCN, AllowedKeyAlgos: p.AllowedKeyAlgos, MinRSABits: p.MinRSABits, NameRules: p.NameRules}
	return out
}

// profileWithExtensions resolves registry types at issue time.
func (s *Store) profileWithExtensions(ctx context.Context, p domain.PKIProfile) (pki.Profile, error) {
	out := toPKIProfile(p)
	for _, e := range p.Extensions {
		var vt string
		if err := s.db.QueryRowContext(ctx, s.query(`SELECT value_type FROM pki_oid_defs WHERE id=$1`), e.OIDDefID).Scan(&vt); err != nil {
			return out, err
		}
		out.Extensions = append(out.Extensions, pki.ExtensionSpec{OID: e.OID, ValueType: vt, Value: e.Value, Critical: e.Critical})
	}
	return out, nil
}

// ---------------------------------------------------------------- requests and issuance

func sansOf(c *x509.CertificateRequest) string {
	var parts []string
	parts = append(parts, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		parts = append(parts, ip.String())
	}
	parts = append(parts, c.EmailAddresses...)
	for _, u := range c.URIs {
		parts = append(parts, u.String())
	}
	return strings.Join(parts, ", ")
}

func parseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	block, _ := pemDecode(csrPEM)
	if block == nil {
		return nil, fmt.Errorf("the request is not PEM encoded")
	}
	return x509.ParseCertificateRequest(block)
}

// SubmitCertRequest records a request after checking the CSR against the
// profile, so mistakes surface immediately instead of at approval time.
// renewsID optionally names the certificate being renewed.
func (s *Store) SubmitCertRequest(ctx context.Context, requesterID, caID, profileID, csrPEM string, days int, renewsID, remote string) (string, error) {
	ca, err := s.loadCARow(ctx, caID)
	if err != nil {
		return "", err
	}
	if ca.Status != "active" {
		return "", fmt.Errorf("that CA is retired")
	}
	prof, err := s.loadProfile(ctx, profileID)
	if err != nil {
		return "", err
	}
	if err = profileAllowsCA(prof, caID); err != nil {
		return "", err
	}
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return "", fmt.Errorf("invalid CSR: %w", err)
	}
	if _, err = pki.CheckCSR(toPKIProfile(prof), csr, days); err != nil {
		return "", err
	}
	id, err := randomUUID()
	if err != nil {
		return "", err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO pki_requests(id,ca_id,profile_id,requester_id,csr_pem,subject,requested_days,renews_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`), id, caID, profileID, requesterID, csrPEM, csr.Subject.String()+" "+sansOf(csr), days, renewsID); err != nil {
		return "", err
	}
	_ = s.Audit(ctx, requesterID, "pki.request_submitted", remote, map[string]any{"request_id": id, "ca_id": caID, "profile": prof.Name})
	return id, nil
}

// ApproveCertRequest issues the certificate. Role separation: the approver must
// not be the requester. The CSR is validated again against the profile as it is
// now, so a tightened profile applies to requests still waiting.
func (s *Store) ApproveCertRequest(ctx context.Context, approverID, requestID, remote string) (string, error) {
	var r domain.PKIRequest
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,ca_id,profile_id,requester_id,csr_pem,status,requested_days FROM pki_requests WHERE id=$1`), requestID).Scan(&r.ID, &r.CAID, &r.ProfileID, &r.RequesterID, &r.CSRPEM, &r.Status, &r.RequestedDays)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("request not found")
	}
	if err != nil {
		return "", err
	}
	if r.Status != "pending" {
		return "", fmt.Errorf("the request is already %s", r.Status)
	}
	if r.RequesterID == approverID {
		return "", fmt.Errorf("%w: you cannot approve your own request", ErrPKIForbidden)
	}
	ca, crow, err := s.signerCA(ctx, r.CAID)
	if err != nil {
		return "", err
	}
	if crow.Status != "active" {
		return "", fmt.Errorf("the CA is retired")
	}
	if revoked, rerr := s.caChainRevoked(ctx, r.CAID); rerr != nil {
		return "", rerr
	} else if revoked {
		return "", fmt.Errorf("the CA, or a CA above it, is revoked")
	}
	prof, err := s.loadProfile(ctx, r.ProfileID)
	if err != nil {
		return "", err
	}
	if err = profileAllowsCA(prof, r.CAID); err != nil { // a profile bound after the request was made applies to it too
		return "", fmt.Errorf("the request no longer satisfies its profile: %w", err)
	}
	full, err := s.profileWithExtensions(ctx, prof)
	if err != nil {
		return "", err
	}
	csr, err := parseCSR(r.CSRPEM)
	if err != nil {
		return "", err
	}
	plan, err := pki.CheckCSR(full, csr, r.RequestedDays)
	if err != nil {
		return "", fmt.Errorf("the request no longer satisfies its profile: %w", err)
	}
	der, serial, err := pki.Issue(ca, full, plan, time.Now())
	if err != nil {
		return "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", fmt.Errorf("the issued certificate is invalid and was discarded: %w", err)
	}
	certID, err := randomUUID()
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO pki_certificates(id,ca_id,serial,subject,sans,profile_name,not_before,not_after,cert_pem,requester_id,approver_id,request_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`),
		certID, r.CAID, serial.Text(16), cert.Subject.String(), sansOf(csr), prof.Name, cert.NotBefore.UTC(), cert.NotAfter.UTC(), pki.CertPEM(der), r.RequesterID, approverID, r.ID); err != nil {
		return "", err
	}
	result, err := tx.ExecContext(ctx, s.query(`UPDATE pki_requests SET status='issued',decided_by=$1,decided_at=$2,certificate_id=$3 WHERE id=$4 AND status='pending'`), approverID, time.Now().UTC(), certID, r.ID)
	if err != nil {
		return "", err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return "", fmt.Errorf("the request was decided concurrently")
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	_ = s.Audit(ctx, approverID, "pki.certificate_issued", remote, map[string]any{"certificate_id": certID, "serial": serial.Text(16), "request_id": r.ID, "requester_id": r.RequesterID, "ca_id": r.CAID})
	return certID, nil
}

func (s *Store) RejectCertRequest(ctx context.Context, approverID, requestID, reason, remote string) error {
	var requester, status string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT requester_id,status FROM pki_requests WHERE id=$1`), requestID).Scan(&requester, &status); err != nil {
		return fmt.Errorf("request not found")
	}
	if status != "pending" {
		return fmt.Errorf("the request is already %s", status)
	}
	if requester == approverID {
		return fmt.Errorf("%w: decide requests of other people; withdraw your own instead", ErrPKIForbidden)
	}
	if _, err := s.db.ExecContext(ctx, s.query(`UPDATE pki_requests SET status='rejected',decided_by=$1,decided_at=$2,reason=$3 WHERE id=$4 AND status='pending'`), approverID, time.Now().UTC(), strings.TrimSpace(reason), requestID); err != nil {
		return err
	}
	return s.Audit(ctx, approverID, "pki.request_rejected", remote, map[string]any{"request_id": requestID, "reason": reason})
}

// ListCertRequests lists requests; requesterID limits it to one user's own.
func (s *Store) ListCertRequests(ctx context.Context, requesterID string) ([]domain.PKIRequest, error) {
	q := `SELECT r.id,r.ca_id,c.name,r.profile_id,p.name,r.requester_id,COALESCE(u.username,''),r.subject,r.status,r.reason,r.decided_by,r.certificate_id,r.requested_days,r.created_at FROM pki_requests r JOIN pki_cas c ON c.id=r.ca_id JOIN pki_profiles p ON p.id=r.profile_id LEFT JOIN users u ON u.id=r.requester_id`
	args := []any{}
	if requesterID != "" {
		q += ` WHERE r.requester_id=$1`
		args = append(args, requesterID)
	}
	rows, err := s.db.QueryContext(ctx, s.query(q+` ORDER BY r.created_at DESC LIMIT 200`), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PKIRequest
	for rows.Next() {
		var r domain.PKIRequest
		if err = rows.Scan(&r.ID, &r.CAID, &r.CAName, &r.ProfileID, &r.ProfileName, &r.RequesterID, &r.RequesterName, &r.Subject, &r.Status, &r.Reason, &r.DecidedBy, &r.CertificateID, &r.RequestedDays, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- certificates, revocation, CRL, OCSP

func (s *Store) ListCertificates(ctx context.Context, requesterID string) ([]domain.PKICertificate, error) {
	q := `SELECT x.id,x.ca_id,c.name,x.serial,x.subject,x.sans,x.profile_name,x.status,x.not_before,x.not_after,x.revoked_at,x.revocation_reason,x.created_at FROM pki_certificates x JOIN pki_cas c ON c.id=x.ca_id`
	args := []any{}
	if requesterID != "" {
		q += ` WHERE x.requester_id=$1`
		args = append(args, requesterID)
	}
	rows, err := s.db.QueryContext(ctx, s.query(q+` ORDER BY x.created_at DESC LIMIT 500`), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PKICertificate
	for rows.Next() {
		var c domain.PKICertificate
		var revoked sql.NullTime
		if err = rows.Scan(&c.ID, &c.CAID, &c.CAName, &c.Serial, &c.Subject, &c.SANs, &c.ProfileName, &c.Status, &c.NotBefore, &c.NotAfter, &revoked, &c.RevocationReason, &c.CreatedAt); err != nil {
			return nil, err
		}
		if revoked.Valid {
			t := revoked.Time
			c.RevokedAt = &t
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Certificate returns one certificate with its PEM.
func (s *Store) Certificate(ctx context.Context, id string) (domain.PKICertificate, error) {
	var c domain.PKICertificate
	var revoked sql.NullTime
	err := s.db.QueryRowContext(ctx, s.query(`SELECT x.id,x.ca_id,c.name,x.serial,x.subject,x.sans,x.profile_name,x.status,x.not_before,x.not_after,x.revoked_at,x.revocation_reason,x.created_at,x.cert_pem FROM pki_certificates x JOIN pki_cas c ON c.id=x.ca_id WHERE x.id=$1`), id).
		Scan(&c.ID, &c.CAID, &c.CAName, &c.Serial, &c.Subject, &c.SANs, &c.ProfileName, &c.Status, &c.NotBefore, &c.NotAfter, &revoked, &c.RevocationReason, &c.CreatedAt, &c.CertPEM)
	if err == sql.ErrNoRows {
		return c, fmt.Errorf("certificate not found")
	}
	if revoked.Valid {
		t := revoked.Time
		c.RevokedAt = &t
	}
	return c, err
}

// CertificateOwner returns the user who requested a certificate.
func (s *Store) CertificateOwner(ctx context.Context, id string) (string, error) {
	var owner string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT requester_id FROM pki_certificates WHERE id=$1`), id).Scan(&owner)
	return owner, err
}

// RevokeCertificate marks a certificate revoked; the next CRL and OCSP answers reflect it.
func (s *Store) RevokeCertificate(ctx context.Context, actorID, id, reason, remote string) error {
	code, ok := pki.Reasons[reason]
	if !ok {
		return fmt.Errorf("unknown revocation reason %q", reason)
	}
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE pki_certificates SET status='revoked',revoked_at=$1,revocation_reason=$2 WHERE id=$3 AND status='valid'`), time.Now().UTC(), code, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("the certificate is not valid or does not exist")
	}
	return s.Audit(ctx, actorID, "pki.certificate_revoked", remote, map[string]any{"certificate_id": id, "reason": reason})
}

// GenerateCRL builds a fresh CRL for a CA and increments its CRL number.
// GenerateCRL signs a new CRL for the CA. The HTTP layer caches the result; see httpserver.
func (s *Store) GenerateCRL(ctx context.Context, caID string) ([]byte, error) {
	ca, _, err := s.signerCA(ctx, caID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT serial,revoked_at,revocation_reason FROM pki_certificates WHERE ca_id=$1 AND status='revoked'`), caID)
	if err != nil {
		return nil, err
	}
	var revoked []pki.Revoked
	for rows.Next() {
		var serial string
		var at time.Time
		var reason int
		if err = rows.Scan(&serial, &at, &reason); err != nil {
			rows.Close()
			return nil, err
		}
		n, ok := new(big.Int).SetString(serial, 16)
		if ok {
			revoked = append(revoked, pki.Revoked{Serial: n, At: at, Reason: reason})
		}
	}
	rows.Close()
	// One statement both increments and reads the number, so concurrent requests never share one (RFC 5280 5.2.3).
	var number int64
	if err = s.db.QueryRowContext(ctx, s.query(`UPDATE pki_cas SET crl_number=crl_number+1 WHERE id=$1 RETURNING crl_number`), caID).Scan(&number); err != nil {
		return nil, err
	}
	return pki.CreateCRL(ca, revoked, number, time.Now())
}

// OCSP answers a request for certificates issued by caID.
func (s *Store) OCSP(ctx context.Context, caID string, request []byte) ([]byte, error) {
	// Turn away malformed requests and requests for other CAs before touching the CA's key (a decryption, or a call
	// to an external signing service, for every anonymous request).
	row, err := s.loadCARow(ctx, caID)
	if err != nil {
		return nil, err
	}
	cert, err := pki.ParseCertPEM(row.CertPEM)
	if err != nil {
		return nil, err
	}
	if early, perr := pki.PrecheckOCSP(cert, request); perr != nil || early != nil {
		return early, perr
	}
	ca, _, err := s.signerCA(ctx, caID)
	if err != nil {
		return nil, err
	}
	lookup := func(serial *big.Int) pki.Status {
		var status string
		var revoked sql.NullTime
		var reason int
		err := s.db.QueryRowContext(ctx, s.query(`SELECT status,revoked_at,revocation_reason FROM pki_certificates WHERE ca_id=$1 AND serial=$2`), caID, serial.Text(16)).Scan(&status, &revoked, &reason)
		if err != nil {
			return pki.Status{}
		}
		if status == "revoked" && revoked.Valid {
			return pki.Status{Known: true, Revoked: true, RevokedAt: revoked.Time, Reason: reason}
		}
		return pki.Status{Known: true}
	}
	return pki.OCSPResponse(ca, request, lookup, time.Now())
}

// pemDecode returns the DER bytes of the first PEM block.
func pemDecode(s string) ([]byte, bool) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return nil, false
	}
	return b.Bytes, true
}

// runPKIExpiry raises one pki.certificate_expiring audit event per certificate
// (and per CA) that expires within the window. Notification rules turn those
// events into email or webhooks. Each certificate is announced once.
func (s *Store) runPKIExpiry(ctx context.Context, days int) (string, error) {
	horizon := time.Now().UTC().AddDate(0, 0, days)
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT x.id,x.subject,x.not_after,x.requester_id FROM pki_certificates x WHERE x.status='valid' AND x.not_after>$1 AND x.not_after<=$2 AND NOT EXISTS (SELECT 1 FROM pki_expiry_notices n WHERE n.certificate_id=x.id)`), time.Now().UTC(), horizon)
	if err != nil {
		return "", err
	}
	type item struct {
		id, subject, owner string
		at                 time.Time
	}
	var items []item
	for rows.Next() {
		var it item
		if err = rows.Scan(&it.id, &it.subject, &it.at, &it.owner); err != nil {
			rows.Close()
			return "", err
		}
		items = append(items, it)
	}
	rows.Close()
	for _, it := range items {
		if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO pki_expiry_notices(certificate_id) VALUES($1)`), it.id); err != nil {
			return "", err
		}
		_ = s.Audit(ctx, it.owner, "pki.certificate_expiring", "", map[string]any{"certificate_id": it.id, "subject": it.subject, "expires": it.at.Format(time.RFC3339)})
	}
	// CAs: warn once per CA via the same table, keyed by CA id
	caRows, err := s.db.QueryContext(ctx, s.query(`SELECT c.id,c.name,c.not_after FROM pki_cas c WHERE c.status='active' AND c.not_after>$1 AND c.not_after<=$2 AND NOT EXISTS (SELECT 1 FROM pki_expiry_notices n WHERE n.certificate_id=c.id)`), time.Now().UTC(), horizon)
	if err != nil {
		return "", err
	}
	var cas []item
	for caRows.Next() {
		var it item
		if err = caRows.Scan(&it.id, &it.subject, &it.at); err != nil {
			caRows.Close()
			return "", err
		}
		cas = append(cas, it)
	}
	caRows.Close()
	for _, it := range cas {
		if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO pki_expiry_notices(certificate_id) VALUES($1)`), it.id); err != nil {
			return "", err
		}
		_ = s.Audit(ctx, "", "pki.ca_expiring", "", map[string]any{"ca_id": it.id, "name": it.subject, "expires": it.at.Format(time.RFC3339)})
	}
	return fmt.Sprintf("announced %d certificates and %d CAs expiring within %d days", len(items), len(cas), days), nil
}

// confineKeyPath resolves where a file-backend CA key may be written. pki.admin can name any path, and the file is
// created with the server's rights, so the key must lie inside the directory the operator reserved for CA keys
// (NATIVESSO_PKI_KEY_DIR). Without that setting the file backend is not available. Symbolic links in the directory
// part are resolved first, so a link cannot lead out of the key directory.
func confineKeyPath(path string) (string, error) {
	root := strings.TrimSpace(os.Getenv("NATIVESSO_PKI_KEY_DIR"))
	if root == "" {
		return "", fmt.Errorf("the file backend is disabled: set NATIVESSO_PKI_KEY_DIR to the directory that may hold CA keys")
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("NATIVESSO_PKI_KEY_DIR is not usable: %w", err)
	}
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		path = filepath.Join(realRoot, path)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("the key directory does not exist: %w", err)
	}
	resolved := filepath.Join(dir, filepath.Base(path))
	if rel, relErr := filepath.Rel(realRoot, resolved); relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("the key path must be inside %s", realRoot)
	}
	return resolved, nil
}

// caKeyFileMagic starts a CA key file that holds a sealed key. A file without it is a plain PEM key written by an
// earlier release; it still works, and `admin protect-secrets` / a key rotation rewrites it sealed.
const caKeyFileMagic = "nativesso-sealed-ca-key:v1:"

func (s *Store) sealCAKeyFile(id string, keyPEM []byte) ([]byte, error) {
	sealed, err := s.sealCA("CA key file", id, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("a file-backend CA key is stored sealed, which needs NATIVESSO_ENCRYPTION_KEY: %w", err)
	}
	return []byte(caKeyFileMagic + sealed + "\n"), nil
}

// readCAKeyFile returns the PEM key held in a CA key file, sealed or plain. If a key rotation was interrupted after the
// database was updated but before the file was replaced, the staged replacement next to it is used.
func (s *Store) readCAKeyFile(id, path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(data), caKeyFileMagic) {
		return data, nil
	}
	pem, err := s.openCA("CA key file", id, strings.TrimSpace(strings.TrimPrefix(string(data), caKeyFileMagic)))
	if err != nil {
		if staged, serr := os.ReadFile(path + ".rotating"); serr == nil && strings.HasPrefix(string(staged), caKeyFileMagic) {
			if pem2, oerr := s.openCA("CA key file", id, strings.TrimSpace(strings.TrimPrefix(string(staged), caKeyFileMagic))); oerr == nil {
				return pem2, nil
			}
		}
		return nil, err
	}
	return pem, nil
}
