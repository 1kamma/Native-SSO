package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

const (
	sigAlgRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	statusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
)

// LogoutRequest is the part of a SAML LogoutRequest the IdP acts on.
type LogoutRequest struct {
	ID, Issuer, NameID, SessionIndex string
}

// inflateOrRaw decodes the SAMLRequest parameter of either binding.
func decodeXML(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil { return nil, fmt.Errorf("not valid base64") }
	data, err := readLimited(flate.NewReader(bytes.NewReader(raw)))
	if err != nil || len(data) == 0 { data = raw }
	if len(data) > maxRequestBytes { return nil, fmt.Errorf("message is too large") }
	return data, nil
}

// DecodeAuthnRequestXML returns the parsed request together with its XML, which
// the caller needs to check an enveloped signature (HTTP-POST binding).
func DecodeAuthnRequestXML(encoded string) (AuthnRequest, []byte, error) {
	data, err := decodeXML(encoded)
	if err != nil { return AuthnRequest{}, nil, err }
	req, err := DecodeRequest(base64.StdEncoding.EncodeToString(data))
	return req, data, err
}

// DecodeLogoutRequest parses a LogoutRequest.
func DecodeLogoutRequest(encoded string) (LogoutRequest, []byte, error) {
	data, err := decodeXML(encoded)
	if err != nil { return LogoutRequest{}, nil, fmt.Errorf("LogoutRequest %w", err) }
	doc := etree.NewDocument()
	if err = doc.ReadFromBytes(data); err != nil { return LogoutRequest{}, nil, fmt.Errorf("LogoutRequest is not valid XML") }
	root := doc.Root()
	if root == nil || root.Tag != "LogoutRequest" || root.NamespaceURI() != nsProtocol { return LogoutRequest{}, nil, fmt.Errorf("message must be a LogoutRequest") }
	req := LogoutRequest{ID: root.SelectAttrValue("ID", "")}
	if e := root.FindElement("./Issuer"); e != nil { req.Issuer = strings.TrimSpace(e.Text()) }
	if e := root.FindElement("./NameID"); e != nil { req.NameID = strings.TrimSpace(e.Text()) }
	if e := root.FindElement("./SessionIndex"); e != nil { req.SessionIndex = strings.TrimSpace(e.Text()) }
	if req.ID == "" || req.Issuer == "" { return LogoutRequest{}, nil, fmt.Errorf("LogoutRequest needs an ID and Issuer") }
	return req, data, nil
}

// ParseCertificate reads a PEM certificate.
func ParseCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil { return nil, fmt.Errorf("invalid PEM certificate") }
	return x509.ParseCertificate(block.Bytes)
}

// VerifyRedirectSignature checks an HTTP-Redirect binding signature. The signed
// string is rebuilt from the query exactly as received (not re-encoded), as the
// specification requires. Only RSA-SHA256 is accepted.
func VerifyRedirectSignature(rawQuery string, cert *x509.Certificate) error {
	values := map[string]string{}
	for _, pair := range strings.Split(rawQuery, "&") {
		if k, v, ok := strings.Cut(pair, "="); ok { values[k] = v }
	}
	sigAlg, _ := url.QueryUnescape(values["SigAlg"])
	if sigAlg != sigAlgRSASHA256 { return fmt.Errorf("unsupported or missing SigAlg") }
	signature, err := url.QueryUnescape(values["Signature"])
	if err != nil || signature == "" { return fmt.Errorf("the request is not signed") }
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil { return fmt.Errorf("malformed signature") }
	var signed []string
	message := "SAMLRequest"
	if _, ok := values["SAMLResponse"]; ok { message = "SAMLResponse" }
	for _, name := range []string{message, "RelayState", "SigAlg"} {
		if v, ok := values[name]; ok { signed = append(signed, name+"="+v) }
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok { return fmt.Errorf("the registered certificate is not an RSA key") }
	digest := sha256.Sum256([]byte(strings.Join(signed, "&")))
	if err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil { return fmt.Errorf("signature does not verify") }
	return nil
}

// VerifyEnvelopedSignature checks an XML signature on the root element (HTTP-POST binding).
func VerifyEnvelopedSignature(xmlData []byte, cert *x509.Certificate) error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlData); err != nil { return err }
	validator := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	if _, err := validator.Validate(doc.Root()); err != nil { return fmt.Errorf("signature does not verify: %w", err) }
	return nil
}

// Metadata additions are in Identity.Metadata; this builds the signed redirect.

// LogoutResponseURL builds a signed HTTP-Redirect LogoutResponse for destination.
func (id Identity) LogoutResponseURL(issuer, destination, inResponseTo, relayState string, success bool, now time.Time) (string, error) {
	responseID, err := newID()
	if err != nil { return "", err }
	status := statusSuccess
	if !success { status = statusRequester }
	doc := etree.NewDocument()
	root := doc.CreateElement("samlp:LogoutResponse")
	root.CreateAttr("xmlns:samlp", nsProtocol)
	root.CreateAttr("xmlns:saml", nsAssertion)
	root.CreateAttr("ID", responseID)
	root.CreateAttr("Version", "2.0")
	root.CreateAttr("IssueInstant", ts(now))
	root.CreateAttr("Destination", destination)
	if inResponseTo != "" { root.CreateAttr("InResponseTo", inResponseTo) }
	root.CreateElement("saml:Issuer").SetText(issuer)
	root.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", status)
	xmlBytes, err := doc.WriteToBytes()
	if err != nil { return "", err }
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.BestCompression)
	_, _ = w.Write(xmlBytes)
	_ = w.Close()
	parts := []string{"SAMLResponse=" + url.QueryEscape(base64.StdEncoding.EncodeToString(buf.Bytes()))}
	if relayState != "" { parts = append(parts, "RelayState="+url.QueryEscape(relayState)) }
	parts = append(parts, "SigAlg="+url.QueryEscape(sigAlgRSASHA256))
	digest := sha256.Sum256([]byte(strings.Join(parts, "&")))
	sig, err := rsa.SignPKCS1v15(rand.Reader, id.Key, crypto.SHA256, digest[:])
	if err != nil { return "", err }
	parts = append(parts, "Signature="+url.QueryEscape(base64.StdEncoding.EncodeToString(sig)))
	sep := "?"
	if strings.Contains(destination, "?") { sep = "&" }
	return destination + sep + strings.Join(parts, "&"), nil
}
