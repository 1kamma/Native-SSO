package saml

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"

	"nativesso/internal/keys"
)

func identityOf(t *testing.T, kind string) (Identity, *x509.Certificate) {
	t.Helper()
	key, err := keys.Generate(kind)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "idp " + kind}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return Identity{Key: key, CertDER: der}, cert
}

var testAssertion = Assertion{Issuer: "https://idp.example/saml/metadata", Audience: "https://sp.example", Recipient: "https://sp.example/acs", InResponseTo: "_req1", NameID: "ann@example.com", NameIDFormat: NameIDEmail, SessionIndex: "s1", AuthnInstant: time.Now(), Attributes: map[string][]string{"mail": {"ann@example.com"}}, AttributeOrder: []string{"mail"}}

var kinds = []string{"rsa", "p256", "p384", "p521", "ed25519"}

func TestSignedAssertionsVerifyForEveryKeyType(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			id, cert := identityOf(t, kind)
			xmlBytes, err := id.SignedResponse(testAssertion, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			parse := func(data []byte) *etree.Element {
				doc := etree.NewDocument()
				if err := doc.ReadFromBytes(data); err != nil {
					t.Fatal(err)
				}
				return doc.Root().FindElement("./Assertion")
			}
			signed, err := ValidateSigned(parse(xmlBytes), cert)
			if err != nil {
				t.Fatalf("valid signature rejected: %v", err)
			}
			if signed.FindElement(".//NameID").Text() != "ann@example.com" {
				t.Error("verified element lacks the content")
			}
			// the same bytes verify through the public entry used for SP requests
			if err = VerifyEnvelopedSignature([]byte(strings.Replace(string(xmlBytes), "samlp:Response", "samlp:Response", 1)), cert); err == nil {
				_ = err // the Response itself is unsigned, so this must fail
				t.Error("an unsigned Response was accepted")
			}
			// tampering with signed content is detected
			tampered := strings.Replace(string(xmlBytes), "ann@example.com", "eve@example.com", 1)
			if _, err = ValidateSigned(parse([]byte(tampered)), cert); err == nil {
				t.Error("tampered assertion accepted")
			}
			// a different key does not verify
			_, other := identityOf(t, kind)
			if _, err = ValidateSigned(parse(xmlBytes), other); err == nil {
				t.Error("wrong certificate accepted")
			}
			// a key of another type does not verify
			otherKind := "ed25519"
			if kind == "ed25519" {
				otherKind = "p256"
			}
			_, mismatched := identityOf(t, otherKind)
			if _, err = ValidateSigned(parse(xmlBytes), mismatched); err == nil {
				t.Error("certificate of another key type accepted")
			}
		})
	}
}

func TestSignedRequestsAndRedirectsForEveryKeyType(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			id, cert := identityOf(t, kind)
			target, err := id.LogoutResponseURL("https://idp.example", "https://sp.example/slo", "_r1", "relay", true, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(target)
			if err = VerifyRedirectSignature(u.RawQuery, cert); err != nil {
				t.Fatalf("redirect signature: %v", err)
			}
			if err = VerifyRedirectSignature(strings.Replace(u.RawQuery, "relay", "other", 1), cert); err == nil {
				t.Error("tampered redirect accepted")
			}
			alg, _ := keys.For(id.Key.Public())
			if !strings.Contains(u.RawQuery, url.QueryEscape(alg.XML)) {
				t.Errorf("SigAlg %s missing", alg.XML)
			}

			// an enveloped signature on a request root (HTTP-POST binding)
			doc := etree.NewDocument()
			root := doc.CreateElement("samlp:LogoutRequest")
			root.CreateAttr("xmlns:samlp", nsProtocol)
			root.CreateAttr("ID", "_lr1")
			root.CreateAttr("Version", "2.0")
			root.CreateElement("saml:Issuer").CreateAttr("xmlns:saml", nsAssertion)
			sig, err := id.signEnveloped(root)
			if err != nil {
				t.Fatal(err)
			}
			root.InsertChildAt(1, sig)
			data, _ := doc.WriteToBytes()
			if err = VerifyEnvelopedSignature(data, cert); err != nil {
				t.Fatalf("POST binding signature: %v", err)
			}
			if err = VerifyEnvelopedSignature([]byte(strings.Replace(string(data), `ID="_lr1"`, `ID="_lr2"`, 1)), cert); err == nil {
				t.Error("altered request accepted")
			}
		})
	}
}

func TestRejectsUnsupportedKeys(t *testing.T) {
	if _, err := keys.ParsePrivate("junk"); err == nil {
		t.Error("junk key parsed")
	}
	if err := keys.CheckPublic(struct{}{}); err == nil {
		t.Error("unknown key type accepted")
	}
}

// TestInteropWithXmlsec signs with every key type and lets xmlsec1 (when
// installed) verify it, as an implementation independent of this code.
func TestInteropWithXmlsec(t *testing.T) {
	bin, err := lookPath("xmlsec1")
	if err != nil {
		t.Skip("xmlsec1 not installed")
	}
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			id, cert := identityOf(t, kind)
			xmlBytes, _ := id.SignedResponse(testAssertion, time.Now())
			dir := t.TempDir()
			os.WriteFile(dir+"/r.xml", xmlBytes, 0o600)
			os.WriteFile(dir+"/c.pem", pemCert(cert.Raw), 0o600)
			out, err := run(bin, "--verify", "--insecure", "--trusted-pem", dir+"/c.pem", "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:assertion:Assertion", dir+"/r.xml")
			if err != nil {
				if kind == "ed25519" && strings.Contains(out, "unsupported") {
					t.Skipf("this xmlsec1 build lacks Ed25519: %s", out)
				}
				t.Fatalf("xmlsec1 rejected the %s signature: %v\n%s", kind, err, out)
			}
		})
	}
}

// TestVerifiesSignaturesMadeByXmlsec checks the other direction: what a service
// provider's own library signs must verify here.
func TestVerifiesSignaturesMadeByXmlsec(t *testing.T) {
	bin, err := lookPath("xmlsec1")
	if err != nil {
		t.Skip("xmlsec1 not installed")
	}
	openssl, err := lookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	type spec struct {
		name, method string
		genkey       []string
	}
	specs := []spec{
		{"rsa", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", []string{"genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"}},
		{"p256", "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", []string{"genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"}},
		{"p384", "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", []string{"genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"}},
		{"p521", "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", []string{"genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"}},
		{"ed25519", "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519", []string{"genpkey", "-algorithm", "ED25519"}},
	}
	for _, sp := range specs {
		t.Run(sp.name, func(t *testing.T) {
			dir := t.TempDir()
			if out, err := run(openssl, append(sp.genkey, "-out", dir+"/k.pem")...); err != nil {
				t.Skipf("openssl: %s", out)
			}
			if out, err := run(openssl, "req", "-new", "-x509", "-key", dir+"/k.pem", "-subj", "/CN=sp", "-days", "2", "-out", dir+"/c.pem"); err != nil {
				t.Skipf("openssl: %s", out)
			}
			template := `<?xml version="1.0"?><samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_x1" Version="2.0"><saml:Issuer>sp</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="` + sp.method + `"/><ds:Reference URI="#_x1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature></samlp:LogoutRequest>`
			os.WriteFile(dir+"/t.xml", []byte(template), 0o600)
			out, err := run(bin, "--sign", "--lax-key-search", "--privkey-pem", dir+"/k.pem,"+dir+"/c.pem", "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:protocol:LogoutRequest", "--output", dir+"/s.xml", dir+"/t.xml")
			if err != nil {
				if sp.name == "ed25519" && strings.Contains(out, "nsupported") {
					t.Skipf("this xmlsec1 build cannot sign Ed25519: %s", out)
				}
				t.Fatalf("xmlsec1 failed to sign with %s: %s", sp.name, out)
			}
			signed, _ := os.ReadFile(dir + "/s.xml")
			certPEM, _ := os.ReadFile(dir + "/c.pem")
			cert, err := ParseCertificate(string(certPEM))
			if err != nil {
				t.Fatal(err)
			}
			if err = VerifyEnvelopedSignature(signed, cert); err != nil {
				t.Fatalf("a signature made by xmlsec1 was rejected: %v", err)
			}
			if err = VerifyEnvelopedSignature([]byte(strings.Replace(string(signed), `<saml:Issuer>sp`, `<saml:Issuer>evil`, 1)), cert); err == nil {
				t.Error("altered xmlsec1 message accepted")
			}
		})
	}
}

func TestRedirectSignatureRejectsRepeatedParameters(t *testing.T) {
	for _, q := range []string{"SAMLRequest=a&SAMLRequest=b&SigAlg=x&Signature=y", "SAMLRequest=a&RelayState=1&RelayState=2&SigAlg=x&Signature=y", "SAMLRequest=a&SigAlg=x&Signature=y&Signature=z"} {
		err := VerifyRedirectSignature(q, nil)
		if err == nil || !strings.Contains(err.Error(), "repeated") {
			t.Errorf("%q: %v", q, err)
		}
	}
}

// S-1: a percent-encoded parameter name decodes to a SAML parameter but is not the literal name the
// signature covers, so the handler could act on a forged copy while the signed copy verified.
func TestRedirectQueryRejectsEncodedParameterNames(t *testing.T) {
	for _, q := range []string{
		"SAML%52equest=forged&Relay%53tate=forged&SAMLRequest=signed&RelayState=r&SigAlg=x&Signature=y",
		"SAMLRequest=signed&SigAlg=x&Sig%6eature=forged&Signature=y",
		"SAMLRequest=signed&SAML+Request=forged&SigAlg=x&Signature=y",
	} {
		if _, err := RedirectParams(q); err == nil {
			t.Errorf("RedirectParams accepted %q", q)
		}
		if err := VerifyRedirectSignature(q, nil); err == nil || !strings.Contains(err.Error(), "encoded") {
			t.Errorf("VerifyRedirectSignature(%q): %v", q, err)
		}
	}
	values, err := RedirectParams("SAMLRequest=a%2Bb&RelayState=x%20y&SigAlg=s&Signature=t")
	if err != nil || values["SAMLRequest"] != "a+b" || values["RelayState"] != "x y" {
		t.Errorf("a normal query was not parsed: %v %v", values, err)
	}
}
