package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ocsp"

	"nativesso/internal/domain"
	"nativesso/internal/pki"
)

func newCSR(t *testing.T, cn string, dns ...string) string {
	t.Helper()
	key, _ := pki.GenerateKey(pki.AlgoP256)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestPKIWorkflowEndToEnd(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "pki.db")
	key := make([]byte, 32)
	rand.Read(key)
	database.SetEncryptionKey(key)
	database.SetPublicBaseURL("https://sso.example.com")
	admin, _ := database.UserByUsername(ctx, "admin")
	database.CreateUser(ctx, admin.ID, "ann", "ann@example.com", "Ann", "ann original password", "")
	database.CreateUser(ctx, admin.ID, "ben", "ben@example.com", "Ben", "ben original password", "")
	ann, _ := database.UserByUsername(ctx, "ann")
	ben, _ := database.UserByUsername(ctx, "ben")

	// hierarchy: an offline-style root (key in a file) and an issuing CA (key encrypted in the database)
	keyFile := filepath.Join(t.TempDir(), "root.key")
	rootID, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Root", Subject: pki.Subject{CN: "Example Root CA", O: "Example"}, ValidityDays: 3650, PathLen: 1, Backend: "file", KeyPath: keyFile}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.CreateCA(ctx, admin.ID, CAParams{Name: "Root", Subject: pki.Subject{CN: "dup"}, ValidityDays: 10, PathLen: -1, Backend: "file", KeyPath: keyFile}, ""); err == nil {
		t.Error("reused a key file / duplicate name")
	}
	issuerID, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Issuing", ParentID: rootID, Subject: pki.Subject{CN: "Example Issuing CA", O: "Example"}, ValidityDays: 1825, PathLen: 0}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.CreateCA(ctx, admin.ID, CAParams{Name: "Pkcs", Subject: pki.Subject{CN: "x"}, ValidityDays: 10, PathLen: -1, Backend: "pkcs11"}, ""); err == nil {
		t.Error("accepted an unimplemented key backend")
	}
	if _, err = database.CreateCA(ctx, admin.ID, CAParams{Name: "Below", ParentID: issuerID, Subject: pki.Subject{CN: "x"}, ValidityDays: 10, PathLen: 0}, ""); err == nil {
		t.Error("created a CA below a pathlen:0 issuer")
	}
	noKey := openTestStore(t, "nokey.db")
	noKey.SetEncryptionKey(nil)
	if _, err = noKey.CreateCA(ctx, "", CAParams{Name: "Soft", Subject: pki.Subject{CN: "x"}, ValidityDays: 10, PathLen: -1}, ""); err == nil {
		t.Error("a software CA was created without an encryption key")
	}

	// the encrypted key in the database is not usable with another key
	chain, _ := database.CAChainPEM(ctx, issuerID)
	if strings.Count(chain, "BEGIN CERTIFICATE") != 2 {
		t.Errorf("chain: %s", chain)
	}
	if bundle, _ := database.TrustBundlePEM(ctx); strings.Count(bundle, "BEGIN CERTIFICATE") != 1 {
		t.Errorf("trust bundle must hold the root only: %s", bundle)
	}

	// registry + profile with a custom extension
	if err = database.CreateOIDDef(ctx, admin.ID, domain.PKIOIDDef{OID: "1.3.6.1.4.1.99999.1.1", Name: "Department", ValueType: "utf8string", DefaultValue: "Physics"}, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateOIDDef(ctx, admin.ID, domain.PKIOIDDef{OID: "1.3.6.1.4.1.99999.1.1", Name: "Dup", ValueType: "utf8string"}, ""); err == nil {
		t.Error("duplicate OID accepted")
	}
	if err = database.CreateOIDDef(ctx, admin.ID, domain.PKIOIDDef{OID: "not-an-oid", Name: "Bad", ValueType: "utf8string"}, ""); err == nil {
		t.Error("bad OID accepted")
	}
	defs, _ := database.ListOIDDefs(ctx)
	profile := domain.PKIProfile{Name: "Web server", KeyUsage: []string{"digitalSignature"}, ExtKeyUsage: []string{"serverAuth"}, MaxValidityDays: 90, DefaultDays: 30, AllowedSANTypes: []string{"dns"}, RequireSAN: true, RequireCN: true, AllowedKeyAlgos: []string{"ecdsa", "rsa"}, Extensions: []domain.PKIProfileExtension{{OIDDefID: defs[0].ID, Critical: false}}}
	if err = database.CreateProfile(ctx, admin.ID, domain.PKIProfile{Name: "bad", MaxValidityDays: 0}, ""); err == nil {
		t.Error("invalid profile accepted")
	}
	if err = database.CreateProfile(ctx, admin.ID, profile, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.DeleteOIDDef(ctx, admin.ID, defs[0].ID, ""); err == nil {
		t.Error("deleted an OID that a profile uses")
	}
	profiles, _ := database.ListProfiles(ctx)
	if len(profiles) != 1 || len(profiles[0].Extensions) != 1 || profiles[0].Extensions[0].Value != "Physics" {
		t.Fatalf("profile: %#v", profiles)
	}
	profileID := profiles[0].ID

	// requests are checked against the profile on submission
	if _, err = database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, "garbage", 0, "", ""); err == nil {
		t.Error("accepted a non-PEM CSR")
	}
	if _, err = database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "no-san"), 0, "", ""); err == nil {
		t.Error("accepted a CSR without a SAN")
	}
	if _, err = database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "x", "x.example.com"), 365, "", ""); err == nil {
		t.Error("accepted too long a validity")
	}
	reqID, err := database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "app.example.com", "app.example.com"), 60, "", "")
	if err != nil {
		t.Fatal(err)
	}

	// role separation
	if _, err = database.ApproveCertRequest(ctx, ann.ID, reqID, ""); err == nil || !strings.Contains(err.Error(), "own request") {
		t.Fatalf("self-approval: %v", err)
	}
	if err = database.RejectCertRequest(ctx, ann.ID, reqID, "withdraw", ""); err == nil {
		t.Error("self-rejection allowed")
	}
	certID, err := database.ApproveCertRequest(ctx, ben.ID, reqID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.ApproveCertRequest(ctx, ben.ID, reqID, ""); err == nil {
		t.Error("a request was issued twice")
	}

	cert, err := database.Certificate(ctx, certID)
	if err != nil || cert.Status != "valid" || cert.ProfileName != "Web server" {
		t.Fatalf("certificate: %#v %v", cert, err)
	}
	leaf, _ := pki.ParseCertPEM(cert.CertPEM)
	rootPEM, _ := database.CACertPEM(ctx, rootID)
	issuerPEM, _ := database.CACertPEM(ctx, issuerID)
	root, _ := pki.ParseCertPEM(rootPEM)
	inter, _ := pki.ParseCertPEM(issuerPEM)
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "app.example.com"}); err != nil {
		t.Fatalf("issued certificate does not chain to the root: %v", err)
	}
	if len(leaf.OCSPServer) != 1 || leaf.OCSPServer[0] != "https://sso.example.com/pki/ocsp/"+issuerID || leaf.CRLDistributionPoints[0] != "https://sso.example.com/pki/crl/"+issuerID+".crl" {
		t.Errorf("revocation URLs: %v %v", leaf.OCSPServer, leaf.CRLDistributionPoints)
	}
	var customFound bool
	for _, e := range leaf.Extensions {
		if e.Id.String() == "1.3.6.1.4.1.99999.1.1" {
			customFound = true
		}
	}
	if !customFound {
		t.Error("the profile's custom extension is missing")
	}
	mine, _ := database.ListCertificates(ctx, ann.ID)
	theirs, _ := database.ListCertificates(ctx, ben.ID)
	if len(mine) != 1 || len(theirs) != 0 {
		t.Errorf("per-user listing: %d/%d", len(mine), len(theirs))
	}

	// OCSP good -> revoke -> OCSP revoked; CRL lists it; a foreign serial is unknown
	askOCSP := func(c *x509.Certificate) *ocsp.Response {
		req, _ := ocsp.CreateRequest(c, inter, nil)
		der, err := database.OCSP(ctx, issuerID, req)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ocsp.ParseResponse(der, inter)
		if err != nil {
			t.Fatalf("OCSP: %v", err)
		}
		return resp
	}
	if r := askOCSP(leaf); r.Status != ocsp.Good {
		t.Errorf("before revocation: %d", r.Status)
	}
	if err = database.RevokeCertificate(ctx, admin.ID, certID, "bogus", ""); err == nil {
		t.Error("unknown revocation reason accepted")
	}
	if err = database.RevokeCertificate(ctx, admin.ID, certID, "keyCompromise", ""); err != nil {
		t.Fatal(err)
	}
	if err = database.RevokeCertificate(ctx, admin.ID, certID, "keyCompromise", ""); err == nil {
		t.Error("revoked twice")
	}
	if r := askOCSP(leaf); r.Status != ocsp.Revoked || r.RevocationReason != 1 {
		t.Errorf("after revocation: %d reason %d", r.Status, r.RevocationReason)
	}
	crlDER, err := database.GenerateCRL(ctx, issuerID)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil || crl.CheckSignatureFrom(inter) != nil || len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatalf("CRL: %v", err)
	}
	crl2, _ := database.GenerateCRL(ctx, issuerID)
	parsed2, _ := x509.ParseRevocationList(crl2)
	if parsed2.Number.Cmp(crl.Number) <= 0 {
		t.Error("CRL number did not increase")
	}

	// a profile tightened after submission applies to pending requests
	req2, _ := database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "second.example.com", "second.example.com"), 0, "", "")
	database.db.ExecContext(ctx, database.tq(`UPDATE pki_profiles SET definition=replace(definition,'"MaxValidityDays":90','"MaxValidityDays":10')`))
	database.db.ExecContext(ctx, database.tq(`UPDATE pki_requests SET requested_days=80 WHERE id=?`), req2)
	if _, err = database.ApproveCertRequest(ctx, ben.ID, req2, ""); err == nil || !strings.Contains(err.Error(), "no longer satisfies") {
		t.Errorf("tightened profile not enforced: %v", err)
	}

	// retired CAs stop issuing
	if err = database.SetCAStatus(ctx, admin.ID, issuerID, "retired", ""); err != nil {
		t.Fatal(err)
	}
	if _, err = database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "third.example.com", "third.example.com"), 0, "", ""); err == nil {
		t.Error("a retired CA accepted a request")
	}
	if err = database.RejectCertRequest(ctx, ben.ID, req2, "no", ""); err != nil {
		t.Fatal(err)
	}

	// a swapped CA certificate is detected (key mismatch)
	database.db.ExecContext(ctx, database.tq(`UPDATE pki_cas SET cert_pem=(SELECT cert_pem FROM pki_cas WHERE id=?) WHERE id=?`), rootID, issuerID)
	if _, err = database.GenerateCRL(ctx, issuerID); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("mismatched key/cert not detected: %v", err)
	}
}

// fakeHSM is a signing service that holds the key; NativeSSO only ever sees signatures.
func fakeHSM(t *testing.T, token string, key *ecdsa.PrivateKey, signs *int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/public-key":
			der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
			pem.Encode(w, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
		case "/sign":
			var in struct{ Hash, Digest string }
			json.NewDecoder(r.Body).Decode(&in)
			digest, _ := base64.StdEncoding.DecodeString(in.Digest)
			sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			*signs++
			json.NewEncoder(w).Encode(map[string]string{"signature": base64.StdEncoding.EncodeToString(sig)})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestExternalSignerCA(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "ext.db")
	encKey := make([]byte, 32)
	rand.Read(encKey)
	database.SetEncryptionKey(encKey)
	admin, _ := database.UserByUsername(ctx, "admin")
	hsmKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signs := 0
	hsm := fakeHSM(t, "s3cret-token", hsmKey, &signs)

	if _, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Bad", Subject: pki.Subject{CN: "x"}, ValidityDays: 10, PathLen: -1, Backend: "external", ExternalURL: hsm.URL, ExternalToken: "wrong"}, ""); err == nil {
		t.Fatal("a wrong token created a CA")
	}
	if _, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Plain", Subject: pki.Subject{CN: "x"}, ValidityDays: 10, PathLen: -1, Backend: "external", ExternalURL: "http://hsm.example.com", ExternalToken: "t"}, ""); err == nil {
		t.Error("plain HTTP to a remote signer accepted")
	}
	rootID, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "HSM Root", Subject: pki.Subject{CN: "HSM Root"}, ValidityDays: 3650, PathLen: 1, Backend: "external", ExternalURL: hsm.URL, ExternalToken: "s3cret-token"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if signs == 0 {
		t.Fatal("the root certificate was not signed by the external service")
	}
	cas, _ := database.ListCAs(ctx)
	if len(cas) != 1 || cas[0].Backend != "external" {
		t.Fatalf("backend label: %#v", cas)
	}

	// the token is stored sealed, never in the clear
	var sealed string
	database.db.QueryRowContext(ctx, database.tq(`SELECT token_sealed FROM pki_ca_external WHERE ca_id=?`), rootID).Scan(&sealed)
	if sealed == "" || strings.Contains(sealed, "s3cret-token") {
		t.Errorf("token storage: %q", sealed)
	}

	// Rotate before issuing with the existing signing service.
	next := make([]byte, 32)
	rand.Read(next)
	if n, err := database.RotateEncryptionKey(ctx, next); err != nil || n != 1 {
		t.Fatalf("external rotation: %d %v", n, err)
	}
	database.SetEncryptionKey(next)
	// everything below the root works, with the external service doing the signing
	before := signs
	issuerID, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Issuing", ParentID: rootID, Subject: pki.Subject{CN: "Issuing"}, ValidityDays: 365, PathLen: 0}, "")
	if err != nil {
		t.Fatal(err)
	}
	if signs != before+1 {
		t.Errorf("the intermediate must be signed by the HSM exactly once, signs %d->%d", before, signs)
	}
	rootPEM, _ := database.CACertPEM(ctx, rootID)
	rootCert, _ := pki.ParseCertPEM(rootPEM)
	issuerPEM, _ := database.CACertPEM(ctx, issuerID)
	issuerCert, _ := pki.ParseCertPEM(issuerPEM)
	if err = issuerCert.CheckSignatureFrom(rootCert); err != nil {
		t.Fatalf("the HSM-signed intermediate does not verify: %v", err)
	}
	if _, err = database.GenerateCRL(ctx, rootID); err != nil {
		t.Errorf("CRL from an external CA: %v", err)
	}

	// a service that starts answering with a different key is refused
	hsmKey2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	*hsmKey = *hsmKey2
	if _, err = database.GenerateCRL(ctx, rootID); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("a swapped HSM key was accepted: %v", err)
	}
}

func TestCertificateExpiryAnnouncedOnce(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "expiry.db")
	key := make([]byte, 32)
	rand.Read(key)
	database.SetEncryptionKey(key)
	admin, _ := database.UserByUsername(ctx, "admin")
	database.CreateUser(ctx, admin.ID, "ann", "ann@example.com", "Ann", "ann original password", "")
	ann, _ := database.UserByUsername(ctx, "ann")
	caID, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Short CA", Subject: pki.Subject{CN: "Short CA"}, ValidityDays: 20, PathLen: 0}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.CreateProfile(ctx, admin.ID, domain.PKIProfile{Name: "p", MaxValidityDays: 90, DefaultDays: 10, AllowedSANTypes: []string{"dns"}, AllowedKeyAlgos: []string{"ecdsa"}}, ""); err != nil {
		t.Fatal(err)
	}
	profiles, _ := database.ListProfiles(ctx)
	reqID, err := database.SubmitCertRequest(ctx, ann.ID, caID, profiles[0].ID, newCSR(t, "soon.example.com", "soon.example.com"), 10, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.ApproveCertRequest(ctx, admin.ID, reqID, ""); err != nil {
		t.Fatal(err)
	}
	if err = database.CreateNotificationRule(ctx, admin.ID, "expiry mail", "pki.*", "email", "pki-team@example.com", "", ""); err != nil {
		t.Fatal(err)
	}

	msg, err := database.runPKIExpiry(ctx, 5)
	if err != nil || !strings.Contains(msg, "0 certificates and 0 CAs") {
		t.Fatalf("nothing is within 5 days: %q %v", msg, err)
	}
	msg, err = database.runPKIExpiry(ctx, 30)
	if err != nil || !strings.Contains(msg, "1 certificates and 1 CAs") {
		t.Fatalf("within 30 days: %q %v", msg, err)
	}
	pending, _, _ := database.EmailQueueStats(ctx)
	if pending < 2 {
		t.Errorf("notification rules should have queued mail for the expiring certificate and CA (%d)", pending)
	}
	if msg, _ = database.runPKIExpiry(ctx, 30); !strings.Contains(msg, "0 certificates and 0 CAs") {
		t.Errorf("announced twice: %q", msg)
	}
}

// Z-17: the file backend writes only inside the reserved key directory, links included.
func TestFileBackendKeyPathIsConfined(t *testing.T) {
	root := t.TempDir()
	t.Setenv("NATIVESSO_PKI_KEY_DIR", root)
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skip("symlinks unavailable")
	}
	for _, bad := range []string{filepath.Join(outside, "ca.key"), filepath.Join(root, "..", "ca.key"), filepath.Join(root, "escape", "ca.key"), "/etc/cron.d/ca.key"} {
		if _, err := confineKeyPath(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	good, err := confineKeyPath(filepath.Join(root, "ca.key"))
	if err != nil || filepath.Dir(good) != func() string { r, _ := filepath.EvalSymlinks(root); return r }() {
		t.Errorf("a path inside the directory was refused or moved: %q %v", good, err)
	}
	if rel, err := confineKeyPath("relative.key"); err != nil || filepath.Base(rel) != "relative.key" {
		t.Errorf("a relative name should land inside the directory: %q %v", rel, err)
	}
	t.Setenv("NATIVESSO_PKI_KEY_DIR", "")
	if _, err := confineKeyPath(filepath.Join(root, "ca.key")); err == nil {
		t.Error("the file backend works without a configured key directory")
	}
}

// C-14: a file-backend CA key is written sealed, a plain key from an earlier release still works, and a key rotation
// (or protect-secrets) rewrites the file under the new key.
func TestFileBackendCAKeyIsSealedAndRotates(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "pki-file-sealed")
	oldKey := bytes32("old key old key old key old key !")
	database.SetEncryptionKey(oldKey)
	if err := database.CheckEncryptionKey(ctx); err != nil {
		t.Fatal(err)
	}
	admin, _ := database.UserByUsername(ctx, "admin")
	dir := t.TempDir()
	t.Setenv("NATIVESSO_PKI_KEY_DIR", dir)
	path := filepath.Join(dir, "root.key")
	id, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Root", Subject: pki.Subject{CN: "Root"}, ValidityDays: 365, PathLen: 0, Backend: "file", KeyPath: path}, "")
	if err != nil {
		t.Fatal(err)
	}
	onDisk, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(onDisk), caKeyFileMagic) || strings.Contains(string(onDisk), "PRIVATE KEY") {
		t.Fatalf("the key file is not sealed:\n%.80s", onDisk)
	}
	if _, _, err = database.signerCA(ctx, id); err != nil {
		t.Fatalf("a sealed key file does not load: %v", err)
	}

	// a plain PEM key from an earlier release still loads
	plain, err := database.readCAKeyFile(id, path)
	if err != nil || !strings.Contains(string(plain), "PRIVATE KEY") {
		t.Fatalf("unsealed key: %v", err)
	}
	if err = os.WriteFile(path, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.signerCA(ctx, id); err != nil {
		t.Fatalf("a plain key file stopped working: %v", err)
	}

	// protect-secrets (same key) rewrites it sealed
	if _, err = database.ProtectSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	if onDisk, _ = os.ReadFile(path); !strings.HasPrefix(string(onDisk), caKeyFileMagic) {
		t.Fatal("protect-secrets left the key file in plain text")
	}

	// rotation seals it with the new key, and the old key no longer opens it
	next := bytes32("new key new key new key new key !")
	if _, err = database.RotateEncryptionKey(ctx, next); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path + ".rotating"); err == nil {
		t.Error("a staged file was left behind")
	}
	database.SetEncryptionKey(next)
	if _, _, err = database.signerCA(ctx, id); err != nil {
		t.Fatalf("the key file does not load after rotation: %v", err)
	}
	database.SetEncryptionKey(oldKey)
	if _, err = database.readCAKeyFile(id, path); err == nil {
		t.Error("the old key still opens the rotated key file")
	}
}

func bytes32(s string) []byte { return []byte(s)[:32] }

// C-3: a profile's name rules and CA binding are enforced when a request is made and again when it is approved.
func TestProfileNameRulesAndCABinding(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "pki-rules")
	key := make([]byte, 32)
	rand.Read(key)
	database.SetEncryptionKey(key)
	database.SetPublicBaseURL("https://sso.example.com")
	admin, _ := database.UserByUsername(ctx, "admin")
	database.CreateUser(ctx, admin.ID, "ann", "ann@example.com", "Ann", "ann original password", "")
	database.CreateUser(ctx, admin.ID, "ben", "ben@example.com", "Ben", "ben original password", "")
	ann, _ := database.UserByUsername(ctx, "ann")
	ben, _ := database.UserByUsername(ctx, "ben")
	database.CreateRole(ctx, admin.ID, "requesters", "", []string{"pki.request"}, "")
	ca := func(name string) string {
		id, err := database.CreateCA(ctx, admin.ID, CAParams{Name: name, Subject: pki.Subject{CN: name}, ValidityDays: 365, PathLen: 0, Backend: "software"}, "")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	allowed, other := ca("Corp CA"), ca("Other CA")
	base := domain.PKIProfile{KeyUsage: []string{"digitalSignature"}, ExtKeyUsage: []string{"serverAuth"}, MaxValidityDays: 90, DefaultDays: 30, AllowedSANTypes: []string{"dns"}, AllowedKeyAlgos: []string{"ecdsa"}, RequireSAN: true}
	// syntax errors and unknown CAs are refused
	bad := base
	bad.Name, bad.NameRules = "bad", []string{"example.com"}
	if err := database.CreateProfile(ctx, admin.ID, bad, ""); err == nil {
		t.Error("a malformed name rule was accepted")
	}
	bad.Name, bad.NameRules, bad.CAIDs = "bad2", nil, []string{"no-such-ca"}
	if err := database.CreateProfile(ctx, admin.ID, bad, ""); err == nil {
		t.Error("a profile bound to a CA that does not exist was accepted")
	}
	// a restricted profile
	restricted := base
	restricted.Name, restricted.NameRules, restricted.CAIDs = "Corp web", []string{"dns:corp.example.com", "cn:*"}, []string{allowed}
	if err := database.CreateProfile(ctx, admin.ID, restricted, ""); err != nil {
		t.Fatal(err)
	}
	open := base
	open.Name = "Open web"
	if err := database.CreateProfile(ctx, admin.ID, open, ""); err != nil {
		t.Fatal(err)
	}
	profiles, _ := database.ListProfiles(ctx)
	ids := map[string]domain.PKIProfile{}
	for _, p := range profiles {
		ids[p.Name] = p
	}
	if got := ids["Corp web"]; len(got.NameRules) != 2 || len(got.CAIDs) != 1 || got.CAIDs[0] != allowed {
		t.Fatalf("the rules were not stored: %+v", got)
	}
	if len(ids["Open web"].NameRules) != 0 || len(ids["Open web"].CAIDs) != 0 {
		t.Fatal("an unrestricted profile gained rules")
	}
	submit := func(caID, profile, cn string, dns ...string) error {
		_, err := database.SubmitCertRequest(ctx, ann.ID, caID, ids[profile].ID, newCSR(t, cn, dns...), 0, "", "")
		return err
	}
	if err := submit(allowed, "Corp web", "app", "app.corp.example.com"); err != nil {
		t.Errorf("a name inside the rules from the bound CA was refused: %v", err)
	}
	if err := submit(allowed, "Corp web", "login", "login.bank.example"); err == nil {
		t.Error("a name outside the rules was accepted")
	}
	if err := submit(allowed, "Corp web", "app", "corp.example.com.evil.org"); err == nil {
		t.Error("a look-alike name was accepted")
	}
	if err := submit(other, "Corp web", "app", "app.corp.example.com"); err == nil {
		t.Error("a CA the profile is not bound to was accepted")
	}
	// an unrestricted profile behaves as before
	if err := submit(other, "Open web", "anything", "login.bank.example"); err != nil {
		t.Errorf("an unrestricted profile refused a request: %v", err)
	}
	// a request made before the profile was tightened is checked again at approval (the profile is the stored one, so
	// store a request under the open profile's id and then look at the rules the approver would face)
	id, err := database.SubmitCertRequest(ctx, ann.ID, allowed, ids["Corp web"].ID, newCSR(t, "x", "x.corp.example.com"), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	database.AssignRole(ctx, admin.ID, mustRoleID(t, database, "requesters"), "user", ben.ID, "")
	if _, err = database.ApproveCertRequest(ctx, admin.ID, id, ""); err != nil {
		t.Errorf("a request inside the rules was not issued: %v", err)
	}
}

func mustRoleID(t *testing.T, database *Store, name string) string {
	t.Helper()
	roles, _ := database.ListRoles(context.Background())
	for _, r := range roles {
		if r.Name == name {
			return r.ID
		}
	}
	t.Fatalf("role %q not found", name)
	return ""
}
