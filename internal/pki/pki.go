// Package pki implements the cryptography of a private certificate authority:
// key generation, CA creation, profile-constrained issuance, custom X.509
// extensions, CRLs and OCSP responses. It has no database or HTTP code.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Key algorithms offered for new keys.
const (
	AlgoRSA3072 = "rsa-3072"
	AlgoRSA4096 = "rsa-4096"
	AlgoP256    = "ecdsa-p256"
	AlgoP384    = "ecdsa-p384"
	AlgoEd25519 = "ed25519"
)

func GenerateKey(algo string) (crypto.Signer, error) {
	switch algo {
	case AlgoRSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case AlgoRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case AlgoP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgoP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case AlgoEd25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	return nil, fmt.Errorf("unsupported key algorithm %q", algo)
}

// MarshalKeyPEM encodes a private key as PKCS#8.
func MarshalKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKeyPEM reads a PKCS#8, PKCS#1 or SEC1 private key.
func ParseKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unsupported private key format")
}

func CertPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func ParseCertPEM(data string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(data))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no certificate found")
	}
	return x509.ParseCertificate(block.Bytes)
}

// ParseCertsPEM reads every certificate in a PEM bundle.
func ParseCertsPEM(data string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(data)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no certificates found")
	}
	return out, nil
}

// Subject is the distinguished name of a CA or certificate.
type Subject struct{ CN, O, OU, C, ST, L string }

func (s Subject) Name() pkix.Name {
	n := pkix.Name{CommonName: s.CN}
	for field, dst := range map[string]*[]string{s.O: &n.Organization, s.OU: &n.OrganizationalUnit, s.C: &n.Country, s.ST: &n.Province, s.L: &n.Locality} {
		if field != "" {
			*dst = []string{field}
		}
	}
	return n
}

// URLs are the endpoints embedded in issued certificates.
type URLs struct{ CRL, OCSP, Issuer string }

// CA is a certificate authority ready to sign.
type CA struct {
	Cert   *x509.Certificate
	Signer crypto.Signer
	URLs   URLs
}

func randomSerial() (*big.Int, error) {
	// 159 bits keeps the DER INTEGER positive and within RFC 5280's 20 octets
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
}

func subjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Bits      asn1.BitString
	}
	if _, err = asn1.Unmarshal(der, &spki); err != nil {
		return nil, err
	}
	sum := sha1Sum(spki.Bits.Bytes)
	return sum[:], nil
}

// CASpec describes a new CA certificate. PathLen < 0 means unlimited.
type CASpec struct {
	Subject      Subject
	ValidityDays int
	PathLen      int
}

// CreateCA issues a CA certificate for key. With parent == nil it is
// self-signed (a root); otherwise it is signed by the parent CA.
func CreateCA(spec CASpec, key crypto.Signer, parent *CA, now time.Time) ([]byte, error) {
	if spec.Subject.CN == "" {
		return nil, fmt.Errorf("a CA needs a common name")
	}
	if spec.ValidityDays < 1 {
		return nil, fmt.Errorf("validity must be at least one day")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	skid, err := subjectKeyID(key.Public())
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: spec.Subject.Name(), NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(0, 0, spec.ValidityDays),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true, SubjectKeyId: skid,
	}
	if spec.PathLen >= 0 {
		tpl.MaxPathLen = spec.PathLen
		tpl.MaxPathLenZero = spec.PathLen == 0
	} else {
		tpl.MaxPathLen = -1
	}
	signerCert, signerKey := tpl, key
	if parent != nil {
		if !parent.Cert.IsCA {
			return nil, fmt.Errorf("the parent is not a CA")
		}
		if parent.Cert.MaxPathLen == 0 && parent.Cert.MaxPathLenZero {
			return nil, fmt.Errorf("the parent CA's path length does not allow subordinate CAs")
		}
		if tpl.NotAfter.After(parent.Cert.NotAfter) {
			tpl.NotAfter = parent.Cert.NotAfter
		}
		signerCert, signerKey = parent.Cert, parent.Signer
		tpl.AuthorityKeyId = parent.Cert.SubjectKeyId
		if parent.URLs.CRL != "" {
			tpl.CRLDistributionPoints = []string{parent.URLs.CRL}
		}
		if parent.URLs.OCSP != "" {
			tpl.OCSPServer = []string{parent.URLs.OCSP}
		}
		if parent.URLs.Issuer != "" {
			tpl.IssuingCertificateURL = []string{parent.URLs.Issuer}
		}
	}
	return x509.CreateCertificate(rand.Reader, tpl, signerCert, key.Public(), signerKey)
}

// ---- OIDs and custom extensions ----

// ParseOID parses dotted-decimal notation and requires a valid arc.
func ParseOID(s string) (asn1.ObjectIdentifier, error) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("%q is not a dotted OID", s)
	}
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p != strconv.Itoa(n) {
			return nil, fmt.Errorf("%q is not a dotted OID", s)
		}
		oid[i] = n
	}
	if oid[0] > 2 || (oid[0] < 2 && oid[1] > 39) {
		return nil, fmt.Errorf("%q has an invalid first arc", s)
	}
	return oid, nil
}

// Value types a custom extension may carry.
var ValueTypes = []string{"utf8string", "printablestring", "ia5string", "integer", "boolean", "octetstring", "oid"}

// ExtensionSpec defines one custom extension to add to certificates.
type ExtensionSpec struct {
	OID, ValueType, Value string
	Critical              bool
}

// EncodeExtension turns a definition into an X.509 extension whose value is the DER encoding of the typed value.
func EncodeExtension(spec ExtensionSpec) (pkix.Extension, error) {
	oid, err := ParseOID(spec.OID)
	if err != nil {
		return pkix.Extension{}, err
	}
	var der []byte
	switch spec.ValueType {
	case "utf8string":
		der, err = asn1.MarshalWithParams(spec.Value, "utf8")
	case "printablestring":
		der, err = asn1.MarshalWithParams(spec.Value, "printable")
	case "ia5string":
		der, err = asn1.MarshalWithParams(spec.Value, "ia5")
	case "integer":
		n, ok := new(big.Int).SetString(spec.Value, 10)
		if !ok {
			return pkix.Extension{}, fmt.Errorf("%q is not an integer", spec.Value)
		}
		der, err = asn1.Marshal(n)
	case "boolean":
		switch strings.ToLower(spec.Value) {
		case "true":
			der, err = asn1.Marshal(true)
		case "false":
			der, err = asn1.Marshal(false)
		default:
			return pkix.Extension{}, fmt.Errorf("a boolean must be true or false")
		}
	case "octetstring":
		raw, herr := hex.DecodeString(strings.ReplaceAll(spec.Value, ":", ""))
		if herr != nil {
			return pkix.Extension{}, fmt.Errorf("an octet string must be hexadecimal")
		}
		der, err = asn1.Marshal(raw)
	case "oid":
		v, perr := ParseOID(spec.Value)
		if perr != nil {
			return pkix.Extension{}, perr
		}
		der, err = asn1.Marshal(v)
	default:
		return pkix.Extension{}, fmt.Errorf("unsupported value type %q", spec.ValueType)
	}
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("encode %s: %w", spec.ValueType, err)
	}
	return pkix.Extension{Id: oid, Critical: spec.Critical, Value: der}, nil
}

// ---- profiles and issuance ----

var keyUsageNames = map[string]x509.KeyUsage{
	"digitalSignature": x509.KeyUsageDigitalSignature, "contentCommitment": x509.KeyUsageContentCommitment, "keyEncipherment": x509.KeyUsageKeyEncipherment,
	"dataEncipherment": x509.KeyUsageDataEncipherment, "keyAgreement": x509.KeyUsageKeyAgreement,
}

var extKeyUsageNames = map[string]x509.ExtKeyUsage{
	"serverAuth": x509.ExtKeyUsageServerAuth, "clientAuth": x509.ExtKeyUsageClientAuth, "codeSigning": x509.ExtKeyUsageCodeSigning,
	"emailProtection": x509.ExtKeyUsageEmailProtection, "timeStamping": x509.ExtKeyUsageTimeStamping, "ocspSigning": x509.ExtKeyUsageOCSPSigning,
}

// KeyUsageNames and ExtKeyUsageNames list what profiles may use.
func KeyUsageNames() []string {
	return []string{"digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment", "keyAgreement"}
}
func ExtKeyUsageNames() []string {
	return []string{"serverAuth", "clientAuth", "codeSigning", "emailProtection", "timeStamping", "ocspSigning"}
}

// Profile constrains what may be issued. Subject alternative names come only
// from the CSR and must be of an allowed type; nothing else in a CSR is trusted.
type Profile struct {
	Name            string
	KeyUsage        []string
	ExtKeyUsage     []string // names above, or dotted OIDs for custom purposes
	MaxValidityDays int
	DefaultDays     int
	AllowedSANTypes []string // dns, ip, email, uri
	RequireSAN      bool
	RequireCN       bool
	AllowedKeyAlgos []string // rsa, ecdsa, ed25519
	MinRSABits      int
	Extensions      []ExtensionSpec
	// NameRules limit the names a request may carry (see names.go); empty means no limit.
	NameRules []string
}

// Validate checks a profile definition.
func (p Profile) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("a profile needs a name")
	}
	if p.MaxValidityDays < 1 || p.MaxValidityDays > 36500 {
		return fmt.Errorf("maximum validity must be between 1 and 36500 days")
	}
	if p.DefaultDays < 1 || p.DefaultDays > p.MaxValidityDays {
		return fmt.Errorf("default validity must be between 1 day and the maximum")
	}
	for _, u := range p.KeyUsage {
		if _, ok := keyUsageNames[u]; !ok {
			return fmt.Errorf("unknown key usage %q", u)
		}
	}
	for _, u := range p.ExtKeyUsage {
		if _, ok := extKeyUsageNames[u]; !ok {
			if _, err := ParseOID(u); err != nil {
				return fmt.Errorf("unknown extended key usage %q", u)
			}
		}
		// A certificate with the OCSP-signing usage is a delegated responder: relying parties accept its answers
		// as the CA's, so one issued to an end entity could report revoked certificates as good.
		if u == "ocspSigning" || u == "1.3.6.1.5.5.7.3.9" {
			return fmt.Errorf("end-entity profiles cannot grant OCSP signing")
		}
	}
	for _, t := range p.AllowedSANTypes {
		if t != "dns" && t != "ip" && t != "email" && t != "uri" {
			return fmt.Errorf("unknown SAN type %q", t)
		}
	}
	if len(p.AllowedKeyAlgos) == 0 {
		return fmt.Errorf("allow at least one key algorithm")
	}
	for _, a := range p.AllowedKeyAlgos {
		if a != "rsa" && a != "ecdsa" && a != "ed25519" {
			return fmt.Errorf("unknown key algorithm %q", a)
		}
	}
	if p.MinRSABits != 0 && (p.MinRSABits < 2048 || p.MinRSABits > 8192) {
		return fmt.Errorf("minimum RSA size must be between 2048 and 8192")
	}
	if err := ValidateNameRules(p.NameRules); err != nil {
		return err
	}
	for _, e := range p.Extensions {
		if oid, err := ParseOID(e.OID); err == nil && reservedExtension(oid) {
			return fmt.Errorf("extension %s is set by the issuing CA and cannot be overridden", e.OID)
		}
		if _, err := EncodeExtension(e); err != nil {
			return fmt.Errorf("extension %s: %w", e.OID, err)
		}
	}
	return nil
}

// reservedExtension reports whether an extension OID belongs to the standard arcs whose values the CA itself
// sets (key usage, basic constraints, SAN, name constraints, key identifiers, CRL distribution points, authority
// information access, ...). A profile may add its own extensions, not duplicate or contradict these.
func reservedExtension(oid asn1.ObjectIdentifier) bool {
	under := func(prefix ...int) bool {
		if len(oid) <= len(prefix) {
			return false
		}
		for i, n := range prefix {
			if oid[i] != n {
				return false
			}
		}
		return true
	}
	return under(2, 5, 29) || under(1, 3, 6, 1, 5, 5, 7, 1)
}

// ReservedOID reports whether the textual OID is one the issuing CA sets itself (see reservedExtension).
func ReservedOID(s string) bool {
	oid, err := ParseOID(s)
	return err == nil && reservedExtension(oid)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Plan is what Validate approves: the exact identity and validity to issue.
type Plan struct {
	Subject          pkix.Name
	DNSNames, Emails []string
	IPs              []net.IP
	URIs             []*url.URL
	Days             int
	PublicKey        crypto.PublicKey
}

// CheckCSR verifies the CSR signature and every constraint of the profile.
func CheckCSR(p Profile, csr *x509.CertificateRequest, days int) (Plan, error) {
	if err := csr.CheckSignature(); err != nil {
		return Plan{}, fmt.Errorf("the CSR signature is invalid: %w", err)
	}
	switch k := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if !contains(p.AllowedKeyAlgos, "rsa") {
			return Plan{}, fmt.Errorf("RSA keys are not allowed by this profile")
		}
		min := p.MinRSABits
		if min == 0 {
			min = 2048
		}
		if k.N.BitLen() < min {
			return Plan{}, fmt.Errorf("RSA keys must be at least %d bits", min)
		}
	case *ecdsa.PublicKey:
		if !contains(p.AllowedKeyAlgos, "ecdsa") {
			return Plan{}, fmt.Errorf("ECDSA keys are not allowed by this profile")
		}
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return Plan{}, fmt.Errorf("only P-256 and P-384 are accepted")
		}
	case ed25519.PublicKey:
		if !contains(p.AllowedKeyAlgos, "ed25519") {
			return Plan{}, fmt.Errorf("Ed25519 keys are not allowed by this profile")
		}
	default:
		return Plan{}, fmt.Errorf("unsupported public key type")
	}
	if p.RequireCN && csr.Subject.CommonName == "" {
		return Plan{}, fmt.Errorf("a common name is required")
	}
	if err := checkNames(p.NameRules, csr); err != nil {
		return Plan{}, err
	}
	if days == 0 {
		days = p.DefaultDays
	}
	if days < 1 || days > p.MaxValidityDays {
		return Plan{}, fmt.Errorf("validity must be between 1 and %d days", p.MaxValidityDays)
	}
	// Only the common name (checked above) is taken from the request. O, OU, C, L, ST, serialNumber and the other
	// RDNs are requester-controlled and would be trusted by relying parties that authorize by them (CR-5).
	plan := Plan{Subject: pkix.Name{CommonName: csr.Subject.CommonName}, Days: days, PublicKey: csr.PublicKey}
	check := func(kind string, n int) error {
		if n > 0 && !contains(p.AllowedSANTypes, kind) {
			return fmt.Errorf("%s names are not allowed by this profile", kind)
		}
		return nil
	}
	if err := check("dns", len(csr.DNSNames)); err != nil {
		return Plan{}, err
	}
	if err := check("ip", len(csr.IPAddresses)); err != nil {
		return Plan{}, err
	}
	if err := check("email", len(csr.EmailAddresses)); err != nil {
		return Plan{}, err
	}
	if err := check("uri", len(csr.URIs)); err != nil {
		return Plan{}, err
	}
	if p.RequireSAN && len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) == 0 {
		return Plan{}, fmt.Errorf("at least one subject alternative name is required")
	}
	plan.DNSNames, plan.IPs, plan.Emails, plan.URIs = csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, csr.URIs
	return plan, nil
}

// Issue signs an end-entity certificate per plan and profile. The result never
// exceeds the CA's own validity.
func Issue(ca *CA, p Profile, plan Plan, now time.Time) ([]byte, *big.Int, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	skid, err := subjectKeyID(plan.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	notAfter := now.AddDate(0, 0, plan.Days)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: plan.Subject, NotBefore: now.Add(-5 * time.Minute), NotAfter: notAfter,
		BasicConstraintsValid: true, IsCA: false, SubjectKeyId: skid, AuthorityKeyId: ca.Cert.SubjectKeyId,
		DNSNames: plan.DNSNames, IPAddresses: plan.IPs, EmailAddresses: plan.Emails, URIs: plan.URIs,
	}
	for _, u := range p.KeyUsage {
		tpl.KeyUsage |= keyUsageNames[u]
	}
	for _, u := range p.ExtKeyUsage {
		if known, ok := extKeyUsageNames[u]; ok {
			tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, known)
		} else if oid, err := ParseOID(u); err == nil {
			tpl.UnknownExtKeyUsage = append(tpl.UnknownExtKeyUsage, oid)
		}
	}
	for _, spec := range p.Extensions {
		if ReservedOID(spec.OID) {
			return nil, nil, fmt.Errorf("extension %s is set by the issuing CA and cannot be overridden", spec.OID)
		}
		ext, err := EncodeExtension(spec)
		if err != nil {
			return nil, nil, err
		}
		tpl.ExtraExtensions = append(tpl.ExtraExtensions, ext)
	}
	if ca.URLs.CRL != "" {
		tpl.CRLDistributionPoints = []string{ca.URLs.CRL}
	}
	if ca.URLs.OCSP != "" {
		tpl.OCSPServer = []string{ca.URLs.OCSP}
	}
	if ca.URLs.Issuer != "" {
		tpl.IssuingCertificateURL = []string{ca.URLs.Issuer}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, plan.PublicKey, ca.Signer)
	return der, serial, err
}
