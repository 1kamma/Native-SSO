package saml

import (
	"bytes"
	"compress/flate"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"

	"nativesso/internal/keys"
)

const (
	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	statusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
)

// LogoutRequest is the part of a SAML LogoutRequest the IdP acts on.
type LogoutRequest struct {
	ID, Issuer, NameID, SessionIndex string
	Destination                      string
	IssueInstant, NotOnOrAfter       time.Time
}

// parseInstant reads an xs:dateTime; it returns the zero time for an absent or malformed value.
func parseInstant(value string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(value))
	if err != nil {
		return time.Time{}
	}
	return t
}

// inflateOrRaw decodes the SAMLRequest parameter of either binding.
func decodeXML(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("not valid base64")
	}
	data, err := readLimited(flate.NewReader(bytes.NewReader(raw)))
	if err != nil || len(data) == 0 {
		data = raw
	}
	if len(data) > maxRequestBytes {
		return nil, fmt.Errorf("message is too large")
	}
	return data, nil
}

// DecodeMessage returns the XML of a SAMLRequest or SAMLResponse parameter
// of either binding (deflated for HTTP-Redirect, plain for HTTP-POST).
func DecodeMessage(encoded string) ([]byte, error) { return decodeXML(encoded) }

// DecodeAuthnRequestXML returns the parsed request together with its XML, which
// the caller needs to check an enveloped signature (HTTP-POST binding).
func DecodeAuthnRequestXML(encoded string) (AuthnRequest, []byte, error) {
	data, err := decodeXML(encoded)
	if err != nil {
		return AuthnRequest{}, nil, err
	}
	req, err := DecodeRequest(base64.StdEncoding.EncodeToString(data))
	return req, data, err
}

// DecodeLogoutRequest parses a LogoutRequest.
func DecodeLogoutRequest(encoded string) (LogoutRequest, []byte, error) {
	data, err := decodeXML(encoded)
	if err != nil {
		return LogoutRequest{}, nil, fmt.Errorf("LogoutRequest %w", err)
	}
	doc := etree.NewDocument()
	if err = doc.ReadFromBytes(data); err != nil {
		return LogoutRequest{}, nil, fmt.Errorf("LogoutRequest is not valid XML")
	}
	root := doc.Root()
	if root == nil || root.Tag != "LogoutRequest" || root.NamespaceURI() != nsProtocol {
		return LogoutRequest{}, nil, fmt.Errorf("message must be a LogoutRequest")
	}
	req := LogoutRequest{ID: root.SelectAttrValue("ID", ""), Destination: root.SelectAttrValue("Destination", ""),
		IssueInstant: parseInstant(root.SelectAttrValue("IssueInstant", "")), NotOnOrAfter: parseInstant(root.SelectAttrValue("NotOnOrAfter", ""))}
	if e := root.FindElement("./Issuer"); e != nil {
		req.Issuer = strings.TrimSpace(e.Text())
	}
	if e := root.FindElement("./NameID"); e != nil {
		req.NameID = strings.TrimSpace(e.Text())
	}
	if e := root.FindElement("./SessionIndex"); e != nil {
		req.SessionIndex = strings.TrimSpace(e.Text())
	}
	if req.ID == "" || req.Issuer == "" {
		return LogoutRequest{}, nil, fmt.Errorf("LogoutRequest needs an ID and Issuer")
	}
	return req, data, nil
}

// ParseCertificate reads a PEM certificate.
func ParseCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, fmt.Errorf("invalid PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// RedirectParams parses the query of an HTTP-Redirect binding message strictly and
// returns its decoded parameters. It refuses a query in which any parameter name is
// percent-encoded (SAML%52equest decodes to SAMLRequest but is not the literal name
// the signature covers) or in which any name is repeated. The handler must read the
// message and RelayState from the result, never from r.FormValue: the signed copy and
// the copy acted on are then the same by construction.
func RedirectParams(rawQuery string) (map[string]string, error) {
	values := map[string]string{}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		if strings.ContainsAny(name, "%+") {
			return nil, fmt.Errorf("an encoded parameter name is not allowed")
		}
		if _, dup := values[name]; dup {
			return nil, fmt.Errorf("the parameter %s is repeated", name)
		}
		decoded, err := url.QueryUnescape(value)
		if err != nil {
			return nil, fmt.Errorf("malformed parameter %s", name)
		}
		values[name] = decoded
	}
	return values, nil
}

// VerifyRedirectSignature checks an HTTP-Redirect binding signature. The signed
// string is rebuilt from the query exactly as received (not re-encoded), as the
// specification requires. RSA-SHA256, ECDSA (SHA-256/384/512) and Ed25519 are accepted.
// The query must pass RedirectParams: no encoded or repeated parameter names.
func VerifyRedirectSignature(rawQuery string, cert *x509.Certificate) error {
	if _, err := RedirectParams(rawQuery); err != nil {
		return err
	}
	values := map[string]string{}
	for _, pair := range strings.Split(rawQuery, "&") {
		if k, v, ok := strings.Cut(pair, "="); ok {
			values[k] = v
		}
	}
	sigAlg, _ := url.QueryUnescape(values["SigAlg"])
	alg, known := keys.ByXML(sigAlg)
	if !known {
		return fmt.Errorf("unsupported or missing SigAlg")
	}
	signature, err := url.QueryUnescape(values["Signature"])
	if err != nil || signature == "" {
		return fmt.Errorf("the request is not signed")
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("malformed signature")
	}
	var signed []string
	message := "SAMLRequest"
	if _, ok := values["SAMLResponse"]; ok {
		message = "SAMLResponse"
	}
	for _, name := range []string{message, "RelayState", "SigAlg"} {
		if v, ok := values[name]; ok {
			signed = append(signed, name+"="+v)
		}
	}
	if err = keys.Verify(cert.PublicKey, alg, []byte(strings.Join(signed, "&")), sig); err != nil {
		return err
	}
	return nil
}

// VerifyEnvelopedSignature checks an XML signature on the root element (HTTP-POST binding).
func VerifyEnvelopedSignature(xmlData []byte, cert *x509.Certificate) error {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlData); err != nil {
		return err
	}
	if _, err := ValidateSigned(doc.Root(), cert); err != nil {
		return fmt.Errorf("signature does not verify: %w", err)
	}
	return nil
}

// Metadata additions are in Identity.Metadata; this builds the signed redirect.

// LogoutResponseURL builds a signed HTTP-Redirect LogoutResponse for destination.
func (id Identity) LogoutResponseURL(issuer, destination, inResponseTo, relayState string, success bool, now time.Time) (string, error) {
	responseID, err := newID()
	if err != nil {
		return "", err
	}
	status := statusSuccess
	if !success {
		status = statusRequester
	}
	doc := etree.NewDocument()
	root := doc.CreateElement("samlp:LogoutResponse")
	root.CreateAttr("xmlns:samlp", nsProtocol)
	root.CreateAttr("xmlns:saml", nsAssertion)
	root.CreateAttr("ID", responseID)
	root.CreateAttr("Version", "2.0")
	root.CreateAttr("IssueInstant", ts(now))
	root.CreateAttr("Destination", destination)
	if inResponseTo != "" {
		root.CreateAttr("InResponseTo", inResponseTo)
	}
	root.CreateElement("saml:Issuer").SetText(issuer)
	root.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", status)
	xmlBytes, err := doc.WriteToBytes()
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.BestCompression)
	_, _ = w.Write(xmlBytes)
	_ = w.Close()
	parts := []string{"SAMLResponse=" + url.QueryEscape(base64.StdEncoding.EncodeToString(buf.Bytes()))}
	if relayState != "" {
		parts = append(parts, "RelayState="+url.QueryEscape(relayState))
	}
	alg, err := keys.For(id.Key.Public())
	if err != nil {
		return "", err
	}
	parts = append(parts, "SigAlg="+url.QueryEscape(alg.XML))
	sig, err := keys.Sign(id.Key, alg, []byte(strings.Join(parts, "&")))
	if err != nil {
		return "", err
	}
	parts = append(parts, "Signature="+url.QueryEscape(base64.StdEncoding.EncodeToString(sig)))
	sep := "?"
	if strings.Contains(destination, "?") {
		sep = "&"
	}
	return destination + sep + strings.Join(parts, "&"), nil
}
