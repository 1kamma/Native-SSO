// Package saml implements the identity-provider side of SAML 2.0 Web Browser
// SSO: AuthnRequest parsing, metadata and signed assertions.
package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/beevik/etree"

	"nativesso/internal/keys"
)

const (
	NameIDEmail      = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	NameIDPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	nsAssertion      = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsProtocol       = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsMetadata       = "urn:oasis:names:tc:SAML:2.0:metadata"
	bindingPOST      = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	bindingRedirect  = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	// maxRequestBytes bounds decompressed AuthnRequests (zip-bomb guard).
	maxRequestBytes = 64 * 1024
)

// AuthnRequest holds the parts of a request the IdP acts on.
type AuthnRequest struct {
	ID, Issuer, ACSURL    string
	ForceAuthn, IsPassive bool
	// Destination is the endpoint the request names; IssueInstant is zero when absent or malformed.
	Destination  string
	IssueInstant time.Time
}

// DecodeRequest decodes the SAMLRequest parameter. The HTTP-Redirect binding
// deflates the XML; HTTP-POST does not, so both encodings are accepted.
func DecodeRequest(encoded string) (AuthnRequest, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return AuthnRequest{}, fmt.Errorf("SAMLRequest is not valid base64")
	}
	data, err := readLimited(flate.NewReader(bytes.NewReader(raw)))
	if err != nil || len(data) == 0 {
		data = raw
	}
	if len(data) > maxRequestBytes {
		return AuthnRequest{}, fmt.Errorf("SAMLRequest is too large")
	}
	doc := etree.NewDocument()
	doc.ReadSettings.Permissive = false
	if err = doc.ReadFromBytes(data); err != nil {
		return AuthnRequest{}, fmt.Errorf("SAMLRequest is not valid XML")
	}
	root := doc.Root()
	if root == nil || root.Tag != "AuthnRequest" || root.NamespaceURI() != nsProtocol {
		return AuthnRequest{}, fmt.Errorf("SAMLRequest must be an AuthnRequest")
	}
	req := AuthnRequest{ID: root.SelectAttrValue("ID", ""), ACSURL: root.SelectAttrValue("AssertionConsumerServiceURL", ""), ForceAuthn: root.SelectAttrValue("ForceAuthn", "") == "true", IsPassive: root.SelectAttrValue("IsPassive", "") == "true",
		Destination: root.SelectAttrValue("Destination", ""), IssueInstant: parseInstant(root.SelectAttrValue("IssueInstant", ""))}
	if issuer := root.FindElement("./Issuer"); issuer != nil {
		req.Issuer = strings.TrimSpace(issuer.Text())
	}
	if req.ID == "" || req.Issuer == "" {
		return AuthnRequest{}, fmt.Errorf("AuthnRequest needs an ID and Issuer")
	}
	return req, nil
}

// Identity is the IdP signing key and certificate.
type Identity struct {
	Key     crypto.Signer
	CertDER []byte
}

// NewIdentity creates a 2048-bit RSA key and a ten-year self-signed certificate.
func NewIdentity() (Identity, error) { return NewIdentityOf("rsa") }

// NewIdentityOf creates a key of the given kind (see keys.Kinds) and a ten-year self-signed certificate.
func NewIdentityOf(kind string) (Identity, error) {
	key, err := keys.Generate(kind)
	if err != nil {
		return Identity{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return Identity{}, err
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "NativeSSO SAML IdP"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return Identity{}, err
	}
	return Identity{Key: key, CertDER: der}, nil
}

// Metadata renders the IdP metadata document.
// Metadata renders the IdP metadata. extraCerts are further DER certificates to publish
// as signing keys: a staged key ahead of activation, and recently retired ones.
func (id Identity) Metadata(entityID, ssoURL, sloURL string, extraCerts ...[]byte) ([]byte, error) {
	doc := etree.NewDocument()
	root := doc.CreateElement("md:EntityDescriptor")
	root.CreateAttr("xmlns:md", nsMetadata)
	root.CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")
	root.CreateAttr("entityID", entityID)
	idp := root.CreateElement("md:IDPSSODescriptor")
	idp.CreateAttr("WantAuthnRequestsSigned", "false")
	idp.CreateAttr("protocolSupportEnumeration", nsProtocol)
	for _, der := range append([][]byte{id.CertDER}, extraCerts...) {
		key := idp.CreateElement("md:KeyDescriptor")
		key.CreateAttr("use", "signing")
		key.CreateElement("ds:KeyInfo").CreateElement("ds:X509Data").CreateElement("ds:X509Certificate").SetText(base64.StdEncoding.EncodeToString(der))
	}
	if sloURL != "" {
		slo := idp.CreateElement("md:SingleLogoutService")
		slo.CreateAttr("Binding", bindingRedirect)
		slo.CreateAttr("Location", sloURL)
	}
	for _, format := range []string{NameIDEmail, NameIDPersistent} {
		idp.CreateElement("md:NameIDFormat").SetText(format)
	}
	for _, binding := range []string{bindingRedirect, bindingPOST} {
		sso := idp.CreateElement("md:SingleSignOnService")
		sso.CreateAttr("Binding", binding)
		sso.CreateAttr("Location", ssoURL)
	}
	doc.Indent(2)
	return doc.WriteToBytes()
}

// Assertion describes what to assert about the signed-in user.
type Assertion struct {
	Issuer, Audience, Recipient, InResponseTo string
	NameID, NameIDFormat, SessionIndex        string
	AuthnInstant                              time.Time
	Attributes                                map[string][]string // rendered in key order for stable output
	AttributeOrder                            []string
	Lifetime                                  time.Duration
}

func newID() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "_" + hex.EncodeToString(b), nil // XML IDs must not start with a digit
}

func ts(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// SignedResponse builds a SAML Response whose Assertion carries an enveloped
// signature (RSA-SHA256, ECDSA or Ed25519 by key type) using exclusive canonicalization.
func (id Identity) SignedResponse(a Assertion, now time.Time) ([]byte, error) {
	if a.Lifetime == 0 {
		a.Lifetime = 5 * time.Minute
	}
	respID, err := newID()
	if err != nil {
		return nil, err
	}
	assertID, err := newID()
	if err != nil {
		return nil, err
	}
	doc := etree.NewDocument()
	resp := doc.CreateElement("samlp:Response")
	resp.CreateAttr("xmlns:samlp", nsProtocol)
	resp.CreateAttr("xmlns:saml", nsAssertion)
	resp.CreateAttr("ID", respID)
	resp.CreateAttr("Version", "2.0")
	resp.CreateAttr("IssueInstant", ts(now))
	resp.CreateAttr("Destination", a.Recipient)
	if a.InResponseTo != "" {
		resp.CreateAttr("InResponseTo", a.InResponseTo)
	}
	resp.CreateElement("saml:Issuer").SetText(a.Issuer)
	resp.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")

	as := resp.CreateElement("saml:Assertion")
	// Declared here too so the assertion canonicalizes identically on its own and inside the Response.
	as.CreateAttr("xmlns:saml", nsAssertion)
	as.CreateAttr("ID", assertID)
	as.CreateAttr("Version", "2.0")
	as.CreateAttr("IssueInstant", ts(now))
	as.CreateElement("saml:Issuer").SetText(a.Issuer)
	subject := as.CreateElement("saml:Subject")
	nameID := subject.CreateElement("saml:NameID")
	nameID.CreateAttr("Format", a.NameIDFormat)
	nameID.SetText(a.NameID)
	confirm := subject.CreateElement("saml:SubjectConfirmation")
	confirm.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	data := confirm.CreateElement("saml:SubjectConfirmationData")
	if a.InResponseTo != "" {
		data.CreateAttr("InResponseTo", a.InResponseTo)
	}
	data.CreateAttr("NotOnOrAfter", ts(now.Add(a.Lifetime)))
	data.CreateAttr("Recipient", a.Recipient)
	cond := as.CreateElement("saml:Conditions")
	cond.CreateAttr("NotBefore", ts(now.Add(-time.Minute)))
	cond.CreateAttr("NotOnOrAfter", ts(now.Add(a.Lifetime)))
	cond.CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText(a.Audience)
	authn := as.CreateElement("saml:AuthnStatement")
	authn.CreateAttr("AuthnInstant", ts(a.AuthnInstant))
	authn.CreateAttr("SessionIndex", a.SessionIndex)
	authn.CreateElement("saml:AuthnContext").CreateElement("saml:AuthnContextClassRef").SetText("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")
	if len(a.AttributeOrder) > 0 {
		statement := as.CreateElement("saml:AttributeStatement")
		for _, name := range a.AttributeOrder {
			attr := statement.CreateElement("saml:Attribute")
			attr.CreateAttr("Name", name)
			attr.CreateAttr("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
			for _, value := range a.Attributes[name] {
				v := attr.CreateElement("saml:AttributeValue")
				v.CreateAttr("xmlns:xs", "http://www.w3.org/2001/XMLSchema")
				v.CreateAttr("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance")
				v.CreateAttr("xsi:type", "xs:string")
				v.SetText(value)
			}
		}
	}

	sig, err := id.signEnveloped(as)
	if err != nil {
		return nil, err
	}
	// The schema wants the signature directly after the assertion's Issuer.
	as.InsertChildAt(1, sig)
	return doc.WriteToBytes()
}

func readLimited(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, maxRequestBytes+1))
}
