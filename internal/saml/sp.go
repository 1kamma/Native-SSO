package saml

import (
	"bytes"
	"compress/flate"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// BuildAuthnRequest creates an AuthnRequest and the query string that sends it
// through the HTTP-Redirect binding. It returns the request ID, which the
// response must echo in InResponseTo.
func BuildAuthnRequest(spEntityID, acsURL, destination, relayState string, now time.Time) (id, redirectURL string, err error) {
	id, err = newID()
	if err != nil { return "", "", err }
	doc := etree.NewDocument()
	root := doc.CreateElement("samlp:AuthnRequest")
	root.CreateAttr("xmlns:samlp", nsProtocol)
	root.CreateAttr("xmlns:saml", nsAssertion)
	root.CreateAttr("ID", id)
	root.CreateAttr("Version", "2.0")
	root.CreateAttr("IssueInstant", ts(now))
	root.CreateAttr("Destination", destination)
	root.CreateAttr("ProtocolBinding", bindingPOST)
	root.CreateAttr("AssertionConsumerServiceURL", acsURL)
	root.CreateElement("saml:Issuer").SetText(spEntityID)
	xmlBytes, err := doc.WriteToBytes()
	if err != nil { return "", "", err }
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.BestCompression)
	_, _ = w.Write(xmlBytes)
	_ = w.Close()
	q := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())}, "RelayState": {relayState}}.Encode()
	sep := "?"
	if strings.Contains(destination, "?") { sep = "&" }
	return id, destination + sep + q, nil
}

// SPMetadata describes this server as a service provider.
func SPMetadata(entityID, acsURL string) ([]byte, error) {
	doc := etree.NewDocument()
	root := doc.CreateElement("md:EntityDescriptor")
	root.CreateAttr("xmlns:md", nsMetadata)
	root.CreateAttr("entityID", entityID)
	sp := root.CreateElement("md:SPSSODescriptor")
	sp.CreateAttr("AuthnRequestsSigned", "false")
	sp.CreateAttr("WantAssertionsSigned", "true")
	sp.CreateAttr("protocolSupportEnumeration", nsProtocol)
	sp.CreateElement("md:NameIDFormat").SetText(NameIDPersistent)
	acs := sp.CreateElement("md:AssertionConsumerService")
	acs.CreateAttr("Binding", bindingPOST)
	acs.CreateAttr("Location", acsURL)
	acs.CreateAttr("index", "0")
	acs.CreateAttr("isDefault", "true")
	doc.Indent(2)
	return doc.WriteToBytes()
}

// ResponseExpect lists what a response must match to be accepted.
type ResponseExpect struct {
	IdPEntityID, SPEntityID, ACSURL, InResponseTo string
	Cert                                          *x509.Certificate
	Now                                           time.Time
}

// Result is the validated identity from a response.
type Result struct {
	NameID, SessionIndex string
	Attributes           map[string][]string
}

func attrTime(e *etree.Element, name string) (time.Time, bool) {
	v := e.SelectAttrValue(name, "")
	if v == "" { return time.Time{}, false }
	t, err := time.Parse(time.RFC3339, v)
	return t, err == nil
}

// ParseResponse validates a SAMLResponse and returns the asserted identity. The
// signature must verify against exp.Cert on either the Response or the Assertion,
// and claims are read only from the element the signature covers, which defeats
// signature-wrapping attacks. Unsolicited responses (no matching InResponseTo)
// are rejected.
func ParseResponse(xmlData []byte, exp ResponseExpect) (Result, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlData); err != nil { return Result{}, fmt.Errorf("the response is not valid XML") }
	root := doc.Root()
	if root == nil || root.Tag != "Response" || root.NamespaceURI() != nsProtocol { return Result{}, fmt.Errorf("the message is not a SAML Response") }

	var assertion *etree.Element
	respSigned := root.FindElement("./Signature") != nil
	if respSigned {
		validated, err := ValidateSigned(root, exp.Cert)
		if err != nil { return Result{}, fmt.Errorf("the response signature is invalid: %w", err) }
		root = validated
		assertions := root.FindElements("./Assertion")
		if len(assertions) != 1 { return Result{}, fmt.Errorf("exactly one assertion is required") }
		assertion = assertions[0]
	} else {
		assertions := root.FindElements("./Assertion")
		if len(assertions) != 1 { return Result{}, fmt.Errorf("exactly one assertion is required") }
		if assertions[0].FindElement("./Signature") == nil { return Result{}, fmt.Errorf("the assertion is not signed") }
		validated, err := ValidateSigned(assertions[0], exp.Cert)
		if err != nil { return Result{}, fmt.Errorf("the assertion signature is invalid: %w", err) }
		assertion = validated
	}

	if st := root.FindElement("./Status/StatusCode"); st == nil || st.SelectAttrValue("Value", "") != statusSuccess { return Result{}, fmt.Errorf("the identity provider did not report success") }
	if exp.InResponseTo == "" || root.SelectAttrValue("InResponseTo", "") != exp.InResponseTo { return Result{}, fmt.Errorf("the response does not answer this login request") }
	if d := root.SelectAttrValue("Destination", ""); d != "" && d != exp.ACSURL { return Result{}, fmt.Errorf("the response is addressed to a different endpoint") }
	if iss := assertion.FindElement("./Issuer"); iss == nil || strings.TrimSpace(iss.Text()) != exp.IdPEntityID { return Result{}, fmt.Errorf("the assertion comes from an unexpected issuer") }

	skew := time.Minute
	if c := assertion.FindElement("./Conditions"); c != nil {
		if t, ok := attrTime(c, "NotBefore"); ok && exp.Now.Add(skew).Before(t) { return Result{}, fmt.Errorf("the assertion is not valid yet") }
		if t, ok := attrTime(c, "NotOnOrAfter"); ok && !exp.Now.Add(-skew).Before(t) { return Result{}, fmt.Errorf("the assertion has expired") }
		audiences := c.FindElements("./AudienceRestriction/Audience")
		// An assertion that names no audience would be valid for every service provider.
		if len(audiences) == 0 { return Result{}, fmt.Errorf("the assertion names no audience") }
		ok := false
		for _, a := range audiences { if strings.TrimSpace(a.Text()) == exp.SPEntityID { ok = true } }
		if !ok { return Result{}, fmt.Errorf("the assertion is meant for another service provider") }
	} else { return Result{}, fmt.Errorf("the assertion has no conditions") }

	bearer := false
	for _, sc := range assertion.FindElements("./Subject/SubjectConfirmation") {
		if sc.SelectAttrValue("Method", "") != "urn:oasis:names:tc:SAML:2.0:cm:bearer" { continue }
		d := sc.FindElement("./SubjectConfirmationData")
		if d == nil { continue }
		// Recipient and InResponseTo must sit inside the signed element: the envelope around a signed assertion is not authenticated.
		if d.SelectAttrValue("Recipient", "") != exp.ACSURL { continue }
		if d.SelectAttrValue("InResponseTo", "") != exp.InResponseTo { continue }
		if t, ok := attrTime(d, "NotOnOrAfter"); !ok || !exp.Now.Add(-skew).Before(t) { continue }
		bearer = true
	}
	if !bearer { return Result{}, fmt.Errorf("no valid bearer subject confirmation") }

	nameID := assertion.FindElement("./Subject/NameID")
	if nameID == nil || strings.TrimSpace(nameID.Text()) == "" { return Result{}, fmt.Errorf("the assertion has no NameID") }
	res := Result{NameID: strings.TrimSpace(nameID.Text()), Attributes: map[string][]string{}}
	if a := assertion.FindElement("./AuthnStatement"); a != nil { res.SessionIndex = a.SelectAttrValue("SessionIndex", "") }
	for _, attr := range assertion.FindElements("./AttributeStatement/Attribute") {
		name := attr.SelectAttrValue("Name", "")
		for _, v := range attr.FindElements("./AttributeValue") { res.Attributes[name] = append(res.Attributes[name], strings.TrimSpace(v.Text())) }
	}
	return res, nil
}
