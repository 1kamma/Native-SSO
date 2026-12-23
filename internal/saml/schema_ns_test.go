package saml

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// Every key type must send a Response whose xsi:type QNames resolve: signing
// once stripped xmlns:xs from the document, and schema-validating providers
// (php-saml, used by Zabbix) refused it as "Not match the
// saml-schema-protocol-2.0.xsd".
func TestSignedResponseKeepsNamespacesForQNameValues(t *testing.T) {
	for _, kind := range []string{"rsa", "p256", "p384", "ed25519"} {
		t.Run(kind, func(t *testing.T) {
			id, err := NewIdentityOf(kind)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			out, err := id.SignedResponse(Assertion{Issuer: "https://idp.example/saml/metadata", Audience: "sp", Recipient: "https://sp.example/acs", NameID: "u1", NameIDFormat: NameIDPersistent, SessionIndex: "s", AuthnInstant: now, AttributeOrder: []string{"uid", "groups"}, Attributes: map[string][]string{"uid": {"alice"}, "groups": {"a", "b"}}}, now)
			if err != nil {
				t.Fatal(err)
			}
			doc := etree.NewDocument()
			if err := doc.ReadFromBytes(out); err != nil {
				t.Fatal(err)
			}
			values := doc.FindElements("//AttributeValue")
			if len(values) != 3 {
				t.Fatalf("got %d attribute values", len(values))
			}
			for _, v := range values {
				typ := v.SelectAttrValue("xsi:type", "")
				prefix, _, ok := strings.Cut(typ, ":")
				if !ok {
					t.Fatalf("xsi:type %q has no prefix", typ)
				}
				if !declared(v, prefix) || !declared(v, "xsi") {
					t.Errorf("xsi:type %q used without its namespace in scope", typ)
				}
			}
			cert, _ := x509.ParseCertificate(id.CertDER)
			if _, err := ValidateSigned(doc.FindElement("//Assertion"), cert); err != nil {
				t.Errorf("signature no longer verifies: %v", err)
			}
		})
	}
}

func declared(el *etree.Element, prefix string) bool {
	for ; el != nil; el = el.Parent() {
		if el.SelectAttr("xmlns:"+prefix) != nil {
			return true
		}
	}
	return false
}
