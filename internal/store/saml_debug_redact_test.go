package store

import (
	"strings"
	"testing"
)

// C-13: recorded SAML messages keep their structure but not the values that make them replayable.
func TestSAMLDebugRedactsSignatureValues(t *testing.T) {
	in := `<saml:Assertion><ds:Signature><ds:SignedInfo><ds:Reference><ds:DigestValue>abc123==</ds:DigestValue></ds:Reference></ds:SignedInfo>` +
		`<ds:SignatureValue>
QUJDREVGRw==
</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIC</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>` +
		`<saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject></saml:Assertion>`
	out := redactSAMLSignatures(in)
	for _, secret := range []string{"abc123==", "QUJDREVGRw=="} {
		if strings.Contains(out, secret) {
			t.Errorf("%q survived redaction: %s", secret, out)
		}
	}
	for _, kept := range []string{"alice@example.com", "MIIC", "<ds:SignatureValue>[redacted]</ds:SignatureValue>", "<ds:DigestValue>[redacted]</ds:DigestValue>"} {
		if !strings.Contains(out, kept) {
			t.Errorf("%q was lost: %s", kept, out)
		}
	}
}
