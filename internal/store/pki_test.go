package store

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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
	if err != nil { t.Fatal(err) }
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
	if err != nil { t.Fatal(err) }
	if _, err = database.CreateCA(ctx, admin.ID, CAParams{Name: "Root", Subject: pki.Subject{CN: "dup"}, ValidityDays: 10, PathLen: -1, Backend: "file", KeyPath: keyFile}, ""); err == nil { t.Error("reused a key file / duplicate name") }
	issuerID, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Issuing", ParentID: rootID, Subject: pki.Subject{CN: "Example Issuing CA", O: "Example"}, ValidityDays: 1825, PathLen: 0}, "")
	if err != nil { t.Fatal(err) }
	if _, err = database.CreateCA(ctx, admin.ID, CAParams{Name: "Pkcs", Subject: pki.Subject{CN: "x"}, ValidityDays: 10, PathLen: -1, Backend: "pkcs11"}, ""); err == nil { t.Error("accepted an unimplemented key backend") }
	if _, err = database.CreateCA(ctx, admin.ID, CAParams{Name: "Below", ParentID: issuerID, Subject: pki.Subject{CN: "x"}, ValidityDays: 10, PathLen: 0}, ""); err == nil { t.Error("created a CA below a pathlen:0 issuer") }
	noKey := openTestStore(t, "nokey.db")
	if _, err = noKey.CreateCA(ctx, "", CAParams{Name: "Soft", Subject: pki.Subject{CN: "x"}, ValidityDays: 10, PathLen: -1}, ""); err == nil { t.Error("a software CA was created without an encryption key") }

	// the encrypted key in the database is not usable with another key
	chain, _ := database.CAChainPEM(ctx, issuerID)
	if strings.Count(chain, "BEGIN CERTIFICATE") != 2 { t.Errorf("chain: %s", chain) }
	if bundle, _ := database.TrustBundlePEM(ctx); strings.Count(bundle, "BEGIN CERTIFICATE") != 1 { t.Errorf("trust bundle must hold the root only: %s", bundle) }

	// registry + profile with a custom extension
	if err = database.CreateOIDDef(ctx, admin.ID, domain.PKIOIDDef{OID: "1.3.6.1.4.1.99999.1.1", Name: "Department", ValueType: "utf8string", DefaultValue: "Physics"}, ""); err != nil { t.Fatal(err) }
	if err = database.CreateOIDDef(ctx, admin.ID, domain.PKIOIDDef{OID: "1.3.6.1.4.1.99999.1.1", Name: "Dup", ValueType: "utf8string"}, ""); err == nil { t.Error("duplicate OID accepted") }
	if err = database.CreateOIDDef(ctx, admin.ID, domain.PKIOIDDef{OID: "not-an-oid", Name: "Bad", ValueType: "utf8string"}, ""); err == nil { t.Error("bad OID accepted") }
	defs, _ := database.ListOIDDefs(ctx)
	profile := domain.PKIProfile{Name: "Web server", KeyUsage: []string{"digitalSignature"}, ExtKeyUsage: []string{"serverAuth"}, MaxValidityDays: 90, DefaultDays: 30, AllowedSANTypes: []string{"dns"}, RequireSAN: true, RequireCN: true, AllowedKeyAlgos: []string{"ecdsa", "rsa"}, Extensions: []domain.PKIProfileExtension{{OIDDefID: defs[0].ID, Critical: false}}}
	if err = database.CreateProfile(ctx, admin.ID, domain.PKIProfile{Name: "bad", MaxValidityDays: 0}, ""); err == nil { t.Error("invalid profile accepted") }
	if err = database.CreateProfile(ctx, admin.ID, profile, ""); err != nil { t.Fatal(err) }
	if err = database.DeleteOIDDef(ctx, admin.ID, defs[0].ID, ""); err == nil { t.Error("deleted an OID that a profile uses") }
	profiles, _ := database.ListProfiles(ctx)
	if len(profiles) != 1 || len(profiles[0].Extensions) != 1 || profiles[0].Extensions[0].Value != "Physics" { t.Fatalf("profile: %#v", profiles) }
	profileID := profiles[0].ID

	// requests are checked against the profile on submission
	if _, err = database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, "garbage", 0, "", ""); err == nil { t.Error("accepted a non-PEM CSR") }
	if _, err = database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "no-san"), 0, "", ""); err == nil { t.Error("accepted a CSR without a SAN") }
	if _, err = database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "x", "x.example.com"), 365, "", ""); err == nil { t.Error("accepted too long a validity") }
	reqID, err := database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "app.example.com", "app.example.com"), 60, "", "")
	if err != nil { t.Fatal(err) }

	// role separation
	if _, err = database.ApproveCertRequest(ctx, ann.ID, reqID, ""); err == nil || !strings.Contains(err.Error(), "own request") { t.Fatalf("self-approval: %v", err) }
	if err = database.RejectCertRequest(ctx, ann.ID, reqID, "withdraw", ""); err == nil { t.Error("self-rejection allowed") }
	certID, err := database.ApproveCertRequest(ctx, ben.ID, reqID, "")
	if err != nil { t.Fatal(err) }
	if _, err = database.ApproveCertRequest(ctx, ben.ID, reqID, ""); err == nil { t.Error("a request was issued twice") }

	cert, err := database.Certificate(ctx, certID)
	if err != nil || cert.Status != "valid" || cert.ProfileName != "Web server" { t.Fatalf("certificate: %#v %v", cert, err) }
	leaf, _ := pki.ParseCertPEM(cert.CertPEM)
	rootPEM, _ := database.CACertPEM(ctx, rootID)
	issuerPEM, _ := database.CACertPEM(ctx, issuerID)
	root, _ := pki.ParseCertPEM(rootPEM)
	inter, _ := pki.ParseCertPEM(issuerPEM)
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root); inters.AddCert(inter)
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "app.example.com"}); err != nil { t.Fatalf("issued certificate does not chain to the root: %v", err) }
	if len(leaf.OCSPServer) != 1 || leaf.OCSPServer[0] != "https://sso.example.com/pki/ocsp/"+issuerID || leaf.CRLDistributionPoints[0] != "https://sso.example.com/pki/crl/"+issuerID+".crl" { t.Errorf("revocation URLs: %v %v", leaf.OCSPServer, leaf.CRLDistributionPoints) }
	var customFound bool
	for _, e := range leaf.Extensions { if e.Id.String() == "1.3.6.1.4.1.99999.1.1" { customFound = true } }
	if !customFound { t.Error("the profile's custom extension is missing") }
	mine, _ := database.ListCertificates(ctx, ann.ID)
	theirs, _ := database.ListCertificates(ctx, ben.ID)
	if len(mine) != 1 || len(theirs) != 0 { t.Errorf("per-user listing: %d/%d", len(mine), len(theirs)) }

	// OCSP good -> revoke -> OCSP revoked; CRL lists it; a foreign serial is unknown
	askOCSP := func(c *x509.Certificate) *ocsp.Response {
		req, _ := ocsp.CreateRequest(c, inter, nil)
		der, err := database.OCSP(ctx, issuerID, req)
		if err != nil { t.Fatal(err) }
		resp, err := ocsp.ParseResponse(der, inter)
		if err != nil { t.Fatalf("OCSP: %v", err) }
		return resp
	}
	if r := askOCSP(leaf); r.Status != ocsp.Good { t.Errorf("before revocation: %d", r.Status) }
	if err = database.RevokeCertificate(ctx, admin.ID, certID, "bogus", ""); err == nil { t.Error("unknown revocation reason accepted") }
	if err = database.RevokeCertificate(ctx, admin.ID, certID, "keyCompromise", ""); err != nil { t.Fatal(err) }
	if err = database.RevokeCertificate(ctx, admin.ID, certID, "keyCompromise", ""); err == nil { t.Error("revoked twice") }
	if r := askOCSP(leaf); r.Status != ocsp.Revoked || r.RevocationReason != 1 { t.Errorf("after revocation: %d reason %d", r.Status, r.RevocationReason) }
	crlDER, err := database.GenerateCRL(ctx, issuerID)
	if err != nil { t.Fatal(err) }
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil || crl.CheckSignatureFrom(inter) != nil || len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 { t.Fatalf("CRL: %v", err) }
	crl2, _ := database.GenerateCRL(ctx, issuerID)
	parsed2, _ := x509.ParseRevocationList(crl2)
	if parsed2.Number.Cmp(crl.Number) <= 0 { t.Error("CRL number did not increase") }

	// a profile tightened after submission applies to pending requests
	req2, _ := database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "second.example.com", "second.example.com"), 0, "", "")
	database.db.ExecContext(ctx, database.tq(`UPDATE pki_profiles SET definition=replace(definition,'"MaxValidityDays":90','"MaxValidityDays":10')`))
	database.db.ExecContext(ctx, database.tq(`UPDATE pki_requests SET requested_days=80 WHERE id=?`), req2)
	if _, err = database.ApproveCertRequest(ctx, ben.ID, req2, ""); err == nil || !strings.Contains(err.Error(), "no longer satisfies") { t.Errorf("tightened profile not enforced: %v", err) }

	// retired CAs stop issuing
	if err = database.SetCAStatus(ctx, admin.ID, issuerID, "retired", ""); err != nil { t.Fatal(err) }
	if _, err = database.SubmitCertRequest(ctx, ann.ID, issuerID, profileID, newCSR(t, "third.example.com", "third.example.com"), 0, "", ""); err == nil { t.Error("a retired CA accepted a request") }
	if err = database.RejectCertRequest(ctx, ben.ID, req2, "no", ""); err != nil { t.Fatal(err) }

	// a swapped CA certificate is detected (key mismatch)
	database.db.ExecContext(ctx, database.tq(`UPDATE pki_cas SET cert_pem=(SELECT cert_pem FROM pki_cas WHERE id=?) WHERE id=?`), rootID, issuerID)
	if _, err = database.GenerateCRL(ctx, issuerID); err == nil || !strings.Contains(err.Error(), "does not match") { t.Errorf("mismatched key/cert not detected: %v", err) }
}
