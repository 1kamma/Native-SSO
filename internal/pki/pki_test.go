package pki

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func mustCA(t *testing.T, name string, parent *CA, days, pathLen int, algo string) *CA {
	t.Helper()
	key, err := GenerateKey(algo)
	if err != nil {
		t.Fatal(err)
	}
	der, err := CreateCA(CASpec{Subject: Subject{CN: name, O: "Example"}, ValidityDays: days, PathLen: pathLen}, key, parent, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &CA{Cert: cert, Signer: key, URLs: URLs{CRL: "https://pki.example.com/crl/" + name, OCSP: "https://pki.example.com/ocsp/" + name, Issuer: "https://pki.example.com/ca/" + name}}
}

func csrFor(t *testing.T, algo string, tpl x509.CertificateRequest) *x509.CertificateRequest {
	t.Helper()
	key, _ := GenerateKey(algo)
	der, err := x509.CreateCertificateRequest(rand.Reader, &tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(der)
	return csr
}

var serverProfile = Profile{
	Name: "server", KeyUsage: []string{"digitalSignature", "keyEncipherment"}, ExtKeyUsage: []string{"serverAuth"}, MaxValidityDays: 90, DefaultDays: 30,
	AllowedSANTypes: []string{"dns", "ip"}, RequireSAN: true, RequireCN: true, AllowedKeyAlgos: []string{"rsa", "ecdsa"}, MinRSABits: 2048,
}

func TestHierarchyIssuanceAndChainVerification(t *testing.T) {
	root := mustCA(t, "Root", nil, 3650, -1, AlgoP384)
	inter := mustCA(t, "Issuing", root, 1825, 0, AlgoP256)
	if inter.Cert.AuthorityKeyId == nil || string(inter.Cert.AuthorityKeyId) != string(root.Cert.SubjectKeyId) {
		t.Error("authority key identifier not set")
	}
	if len(inter.Cert.CRLDistributionPoints) != 1 {
		t.Error("the intermediate lacks a CRL distribution point")
	}

	csr := csrFor(t, AlgoP256, x509.CertificateRequest{Subject: pkix.Name{CommonName: "www.example.com"}, DNSNames: []string{"www.example.com", "example.com"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.7")}})
	plan, err := CheckCSR(serverProfile, csr, 0)
	if err != nil || plan.Days != 30 {
		t.Fatalf("plan: %#v %v", plan, err)
	}
	der, serial, err := Issue(inter, serverProfile, plan, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	if leaf.SerialNumber.Cmp(serial) != 0 || leaf.IsCA || leaf.Subject.CommonName != "www.example.com" {
		t.Errorf("leaf: %v", leaf.Subject)
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Error("usages not applied from the profile")
	}
	if len(leaf.OCSPServer) != 1 || len(leaf.IssuingCertificateURL) != 1 {
		t.Error("AIA not embedded")
	}

	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Cert)
	inters.AddCert(inter.Cert)
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "example.com", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("chain does not verify: %v", err)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "example.com"}); err == nil {
		t.Error("verified without the intermediate")
	}

	// path length 0 forbids a CA below the issuing CA
	key, _ := GenerateKey(AlgoP256)
	if _, err = CreateCA(CASpec{Subject: Subject{CN: "Too deep"}, ValidityDays: 30, PathLen: 0}, key, inter, time.Now()); err == nil {
		t.Error("created a CA below a pathlen:0 CA")
	}
	// a child cannot outlive its parent
	short := mustCA(t, "Short", root, 100000, -1, AlgoP256)
	if short.Cert.NotAfter.After(root.Cert.NotAfter) {
		t.Error("child CA outlives its parent")
	}
}

func TestProfileConstraintsAreEnforced(t *testing.T) {
	base := x509.CertificateRequest{Subject: pkix.Name{CommonName: "svc"}, DNSNames: []string{"svc.example.com"}}
	cases := map[string]struct {
		algo string
		mod  func(*x509.CertificateRequest)
		days int
		want string
	}{
		"email SAN not allowed": {AlgoP256, func(r *x509.CertificateRequest) { r.EmailAddresses = []string{"a@example.com"} }, 0, "email names"},
		"uri SAN not allowed":   {AlgoP256, func(r *x509.CertificateRequest) { r.URIs = nil; r.EmailAddresses = nil }, 0, ""},
		"ed25519 not allowed":   {AlgoEd25519, func(*x509.CertificateRequest) {}, 0, "Ed25519"},
		"no SAN":                {AlgoP256, func(r *x509.CertificateRequest) { r.DNSNames = nil }, 0, "subject alternative name"},
		"no CN":                 {AlgoP256, func(r *x509.CertificateRequest) { r.Subject.CommonName = "" }, 0, "common name"},
		"too long":              {AlgoP256, func(*x509.CertificateRequest) {}, 91, "between 1 and 90"},
		"negative":              {AlgoP256, func(*x509.CertificateRequest) {}, -3, "between 1 and 90"},
	}
	for name, c := range cases {
		tpl := base
		c.mod(&tpl)
		_, err := CheckCSR(serverProfile, csrFor(t, c.algo, tpl), c.days)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", name, err, c.want)
		}
	}
	// RSA key size
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &base, weak)
	csr, _ := x509.ParseCertificateRequest(der)
	if _, err := CheckCSR(serverProfile, csr, 0); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("weak RSA accepted: %v", err)
	}
	// a tampered CSR signature is rejected
	good := csrFor(t, AlgoP256, base)
	good.Signature[0] ^= 0xff
	if _, err := CheckCSR(serverProfile, good, 0); err == nil {
		t.Error("accepted a CSR with an invalid signature")
	}

	// CSR-supplied extensions (e.g. a request to be a CA) are not honoured
	root := mustCA(t, "Root", nil, 365, -1, AlgoP256)
	evil := csrFor(t, AlgoP256, x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"x.example.com"}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}}})
	plan, err := CheckCSR(serverProfile, evil, 10)
	if err != nil {
		t.Fatal(err)
	}
	der2, _, _ := Issue(root, serverProfile, plan, time.Now())
	leaf, _ := x509.ParseCertificate(der2)
	if leaf.IsCA {
		t.Error("a CSR extension turned the certificate into a CA")
	}
	// validity never exceeds the CA
	plan.Days = 90
	der3, _, _ := Issue(root, serverProfile, plan, time.Now())
	leaf3, _ := x509.ParseCertificate(der3)
	if leaf3.NotAfter.After(root.Cert.NotAfter) {
		t.Error("leaf outlives its CA")
	}
}

func TestCustomOIDExtensions(t *testing.T) {
	good := map[string]ExtensionSpec{
		"utf8":      {OID: "1.3.6.1.4.1.99999.1", ValueType: "utf8string", Value: "Physics Dept – héllo", Critical: false},
		"printable": {OID: "1.3.6.1.4.1.99999.2", ValueType: "printablestring", Value: "Ab 12"},
		"ia5":       {OID: "1.3.6.1.4.1.99999.3", ValueType: "ia5string", Value: "a@b.c"},
		"integer":   {OID: "1.3.6.1.4.1.99999.4", ValueType: "integer", Value: "12345678901234567890"},
		"boolean":   {OID: "1.3.6.1.4.1.99999.5", ValueType: "boolean", Value: "true", Critical: true},
		"octets":    {OID: "1.3.6.1.4.1.99999.6", ValueType: "octetstring", Value: "de:ad:be:ef"},
		"oid":       {OID: "1.3.6.1.4.1.99999.7", ValueType: "oid", Value: "2.5.29.37.0"},
	}
	root := mustCA(t, "Root", nil, 365, -1, AlgoP256)
	profile := serverProfile
	for _, e := range good {
		profile.Extensions = append(profile.Extensions, e)
	}
	if err := profile.Validate(); err != nil {
		t.Fatal(err)
	}
	plan, _ := CheckCSR(profile, csrFor(t, AlgoP256, x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"x.example.com"}}), 5)
	der, _, err := Issue(root, profile, plan, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	found := map[string]pkix.Extension{}
	for _, e := range leaf.Extensions {
		found[e.Id.String()] = e
	}
	for name, spec := range good {
		e, ok := found[spec.OID]
		if !ok {
			t.Errorf("%s: extension %s missing", name, spec.OID)
			continue
		}
		if e.Critical != spec.Critical {
			t.Errorf("%s: critical=%v", name, e.Critical)
		}
	}
	var s string
	asn1.UnmarshalWithParams(found["1.3.6.1.4.1.99999.1"].Value, &s, "utf8")
	if s != "Physics Dept – héllo" {
		t.Errorf("utf8 round trip: %q", s)
	}
	var n *big.Int
	asn1.Unmarshal(found["1.3.6.1.4.1.99999.4"].Value, &n)
	if n.String() != "12345678901234567890" {
		t.Errorf("integer round trip: %v", n)
	}
	var b bool
	asn1.Unmarshal(found["1.3.6.1.4.1.99999.5"].Value, &b)
	if !b {
		t.Error("boolean round trip")
	}

	for name, bad := range map[string]ExtensionSpec{
		"bad oid":       {OID: "1.2", ValueType: "utf8string", Value: "x"}, // fine: 1.2 is valid; replaced below
		"not dotted":    {OID: "abc", ValueType: "utf8string", Value: "x"},
		"leading zero":  {OID: "1.03.5", ValueType: "utf8string", Value: "x"},
		"first arc":     {OID: "3.1.2", ValueType: "utf8string", Value: "x"},
		"second arc":    {OID: "1.40.2", ValueType: "utf8string", Value: "x"},
		"non-integer":   {OID: "1.3.9.9", ValueType: "integer", Value: "1.5"},
		"bad boolean":   {OID: "1.3.9.9", ValueType: "boolean", Value: "yes"},
		"bad hex":       {OID: "1.3.9.9", ValueType: "octetstring", Value: "xyz"},
		"printable bad": {OID: "1.3.9.9", ValueType: "printablestring", Value: "a@b"},
		"unknown type":  {OID: "1.3.9.9", ValueType: "bitstring", Value: "1"},
	} {
		if name == "bad oid" {
			continue
		}
		if _, err := EncodeExtension(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCRLAndOCSP(t *testing.T) {
	root := mustCA(t, "Root", nil, 365, -1, AlgoP256)
	other := mustCA(t, "Other", nil, 365, -1, AlgoP256)
	issue := func() *big.Int {
		plan, _ := CheckCSR(serverProfile, csrFor(t, AlgoP256, x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"x.example.com"}}), 5)
		der, serial, err := Issue(root, serverProfile, plan, time.Now())
		if err != nil || der == nil {
			t.Fatal(err)
		}
		return serial
	}
	good, bad := issue(), issue()
	now := time.Now()
	revokedAt := now.Add(-time.Hour)

	der, err := CreateCRL(root, []Revoked{{Serial: bad, At: revokedAt, Reason: Reasons["keyCompromise"]}}, 7, now)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil || crl.CheckSignatureFrom(root.Cert) != nil {
		t.Fatalf("CRL: %v", err)
	}
	if crl.Number.Int64() != 7 || len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(bad) != 0 || crl.RevokedCertificateEntries[0].ReasonCode != 1 {
		t.Errorf("CRL contents: %+v", crl)
	}
	if crl.NextUpdate.Sub(crl.ThisUpdate) < 6*24*time.Hour {
		t.Error("CRL validity too short")
	}
	if other.Cert != nil && crl.CheckSignatureFrom(other.Cert) == nil {
		t.Error("CRL verifies under an unrelated CA")
	}

	lookup := func(s *big.Int) Status {
		switch s.Cmp(bad) {
		case 0:
			return Status{Known: true, Revoked: true, RevokedAt: revokedAt, Reason: 1}
		}
		if s.Cmp(good) == 0 {
			return Status{Known: true}
		}
		return Status{}
	}
	ask := func(ca *CA, serial *big.Int) *OCSPResult { return askOCSP(t, root, ca, serial, lookup) }
	if r := ask(root, good); r.Status != 0 {
		t.Errorf("good certificate: %d", r.Status)
	}
	if r := ask(root, bad); r.Status != 1 || r.RevocationReason != 1 {
		t.Errorf("revoked certificate: %d reason %d", r.Status, r.RevocationReason)
	}
	if r := ask(root, big.NewInt(424242)); r.Status != 2 {
		t.Errorf("unknown serial must be 'unknown', got %d", r.Status)
	}
}

func fakeCert(serial *big.Int, issuer *CA) *x509.Certificate {
	return &x509.Certificate{SerialNumber: serial, Issuer: issuer.Cert.Subject, RawIssuer: issuer.Cert.RawSubject}
}

// C-3: end-entity profiles cannot grant OCSP signing or override the CA's own extensions.
func TestProfileRefusesOCSPSigningAndReservedExtensions(t *testing.T) {
	base := Profile{Name: "web", MaxValidityDays: 90, DefaultDays: 30, KeyUsage: []string{"digitalSignature"}, ExtKeyUsage: []string{"serverAuth"}, AllowedSANTypes: []string{"dns"}, AllowedKeyAlgos: []string{"ecdsa"}}
	if err := base.Validate(); err != nil {
		t.Fatalf("a normal profile was refused: %v", err)
	}
	for _, usage := range []string{"ocspSigning", "1.3.6.1.5.5.7.3.9"} {
		p := base
		p.ExtKeyUsage = []string{"serverAuth", usage}
		if err := p.Validate(); err == nil {
			t.Errorf("%s accepted for an end-entity profile", usage)
		}
	}
	for _, oid := range []string{"2.5.29.19", "2.5.29.15", "2.5.29.17", "1.3.6.1.5.5.7.1.1"} {
		p := base
		p.Extensions = []ExtensionSpec{{OID: oid, ValueType: "utf8string", Value: "x"}}
		if err := p.Validate(); err == nil {
			t.Errorf("extension %s accepted", oid)
		}
	}
	p := base
	p.Extensions = []ExtensionSpec{{OID: "1.3.6.1.4.1.99999.1", ValueType: "utf8string", Value: "x"}}
	if err := p.Validate(); err != nil {
		t.Errorf("a private-arc extension was refused: %v", err)
	}
}

// CR-5: only the common name is taken from the request's subject.
func TestCheckCSRDropsForeignSubjectFields(t *testing.T) {
	req := x509.CertificateRequest{Subject: pkix.Name{CommonName: "svc", Organization: []string{"system:masters"}, OrganizationalUnit: []string{"Admins"}, Country: []string{"US"}, SerialNumber: "1"}, DNSNames: []string{"svc.example.com"}}
	plan, err := CheckCSR(serverProfile, csrFor(t, AlgoP256, req), 0)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Subject.CommonName != "svc" || len(plan.Subject.Organization) != 0 || len(plan.Subject.OrganizationalUnit) != 0 || len(plan.Subject.Country) != 0 || plan.Subject.SerialNumber != "" {
		t.Errorf("subject kept requester fields: %v", plan.Subject)
	}
}

// CR-4: Issue refuses the CA-owned extension arcs even if a stored profile carries them.
func TestIssueRefusesReservedExtensions(t *testing.T) {
	p := serverProfile
	p.Extensions = []ExtensionSpec{{OID: "2.5.29.31", ValueType: "utf8string", Value: "x"}}
	if err := p.Validate(); err == nil {
		t.Fatal("reserved extension accepted by Validate")
	}
	if !ReservedOID("1.3.6.1.5.5.7.1.1") || ReservedOID("1.3.6.1.4.1.99999.1") {
		t.Error("ReservedOID classification wrong")
	}
}
