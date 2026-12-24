package pki

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"fmt"
	"math/big"
	"time"

	"golang.org/x/crypto/ocsp"
)

func sha1Sum(b []byte) [20]byte { return sha1.Sum(b) }

// Revocation reasons (RFC 5280 CRLReason).
var Reasons = map[string]int{"unspecified": 0, "keyCompromise": 1, "caCompromise": 2, "affiliationChanged": 3, "superseded": 4, "cessationOfOperation": 5, "certificateHold": 6}

type Revoked struct {
	Serial *big.Int
	At     time.Time
	Reason int
}

// CRLLifetime is how long a CRL is valid; clients refresh around then.
const CRLLifetime = 7 * 24 * time.Hour

// CreateCRL signs a CRL listing revoked.
func CreateCRL(ca *CA, revoked []Revoked, number int64, now time.Time) ([]byte, error) {
	entries := make([]x509.RevocationListEntry, 0, len(revoked))
	for _, r := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: r.Serial, RevocationTime: r.At, ReasonCode: r.Reason})
	}
	tpl := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(CRLLifetime), RevokedCertificateEntries: entries}
	return x509.CreateRevocationList(rand.Reader, tpl, ca.Cert, ca.Signer)
}

// Status is the answer an OCSP lookup returns for a serial.
type Status struct {
	Known     bool
	Revoked   bool
	RevokedAt time.Time
	Reason    int
}

// PrecheckOCSP parses an OCSP request and checks that it names the CA with certificate cert, without needing the
// CA's private key. It returns a ready error response (malformed or unauthorized) when the request must not be
// answered, and nil when it may go on to OCSPResponse. The endpoint is unauthenticated, so garbage and requests for
// other CAs must be turned away before a key is decrypted or an external signing service is called.
func PrecheckOCSP(cert *x509.Certificate, requestDER []byte) ([]byte, error) {
	req, err := ocsp.ParseRequest(requestDER)
	if err != nil {
		return ocsp.MalformedRequestErrorResponse, nil
	}
	expected, err := ocsp.CreateRequest(cert, cert, &ocsp.RequestOptions{Hash: req.HashAlgorithm})
	if err != nil {
		return nil, err
	}
	probe, err := ocsp.ParseRequest(expected)
	if err != nil {
		return nil, err
	}
	if string(probe.IssuerNameHash) != string(req.IssuerNameHash) || string(probe.IssuerKeyHash) != string(req.IssuerKeyHash) {
		return ocsp.UnauthorizedErrorResponse, nil
	}
	return nil, nil
}

// OCSPResponse answers a request for certificates issued by ca. Unknown serials
// get "unknown", never "good", so the responder cannot vouch for foreign certificates.
func OCSPResponse(ca *CA, requestDER []byte, lookup func(serial *big.Int) Status, now time.Time) ([]byte, error) {
	req, err := ocsp.ParseRequest(requestDER)
	if err != nil {
		return ocsp.MalformedRequestErrorResponse, nil
	}
	// the request must name this CA (issuer name hash + key hash)
	expected, err := ocsp.CreateRequest(ca.Cert, ca.Cert, &ocsp.RequestOptions{Hash: req.HashAlgorithm})
	if err != nil {
		return nil, err
	}
	probe, err := ocsp.ParseRequest(expected)
	if err != nil {
		return nil, err
	}
	if string(probe.IssuerNameHash) != string(req.IssuerNameHash) || string(probe.IssuerKeyHash) != string(req.IssuerKeyHash) {
		return ocsp.UnauthorizedErrorResponse, nil
	}
	st := lookup(req.SerialNumber)
	tpl := ocsp.Response{SerialNumber: req.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(24 * time.Hour), Status: ocsp.Unknown}
	switch {
	case st.Known && st.Revoked:
		tpl.Status, tpl.RevokedAt, tpl.RevocationReason = ocsp.Revoked, st.RevokedAt, st.Reason
	case st.Known:
		tpl.Status = ocsp.Good
	}
	return ocsp.CreateResponse(ca.Cert, ca.Cert, tpl, ca.Signer)
}

// ParseOCSPResponse verifies a response against its issuer (for tests and tools).
func ParseOCSPResponse(der []byte, issuer *x509.Certificate) (*ocsp.Response, error) {
	r, err := ocsp.ParseResponse(der, issuer)
	if err != nil {
		return nil, fmt.Errorf("%w", err)
	}
	return r, nil
}
