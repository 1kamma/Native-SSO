package saml

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"

	"nativesso/internal/keys"
)

const (
	nsDSig          = "http://www.w3.org/2000/09/xmldsig#"
	algExcC14N      = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algEnveloped    = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	algDigestSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
)

// signEnveloped builds an enveloped signature over el with the identity's key.
// RSA and ECDSA go through goxmldsig (ECDSA signatures are written as the r||s
// XML-DSig requires); Ed25519, which goxmldsig lacks, is signed here (RFC 9231).
func (id Identity) signEnveloped(el *etree.Element) (*etree.Element, error) {
	alg, err := keys.For(id.Key.Public())
	if err != nil {
		return nil, err
	}
	// goxmldsig canonicalizes the element it signs in place, and exclusive
	// canonicalization drops namespace declarations used only inside attribute
	// values (xmlns:xs for xsi:type="xs:string"). Sign a copy so the document
	// sent keeps them; the signature is the same, since a verifier's
	// canonicalization drops them too.
	el = el.Copy()
	switch k := id.Key.(type) {
	case ed25519.PrivateKey:
		return signEd25519(el, k, id.CertDER)
	case *rsa.PrivateKey:
		ctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{id.CertDER}, PrivateKey: k}))
		ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
		return ctx.ConstructSignature(el, true)
	case *ecdsa.PrivateKey:
		ctx, err := dsig.NewSigningContext(rawECDSA{k}, [][]byte{id.CertDER})
		if err != nil {
			return nil, err
		}
		ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
		if err = ctx.SetSignatureMethod(alg.XML); err != nil {
			return nil, err
		}
		return ctx.ConstructSignature(el, true)
	}
	return nil, fmt.Errorf("unsupported signing key")
}

// rawECDSA makes an ECDSA key sign in the fixed-width r||s form of XML-DSig instead of ASN.1.
type rawECDSA struct{ *ecdsa.PrivateKey }

func (k rawECDSA) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	der, err := k.PrivateKey.Sign(random, digest, opts)
	if err != nil {
		return nil, err
	}
	var rs struct{ R, S *big.Int }
	if _, err = asn1.Unmarshal(der, &rs); err != nil {
		return nil, err
	}
	size := (k.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	rs.R.FillBytes(out[:size])
	rs.S.FillBytes(out[size:])
	return out, nil
}

// c14n returns the exclusive canonical form of el as it reads in its document.
func c14n(el *etree.Element) ([]byte, error) {
	parent, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}
	detached, err := etreeutils.NSDetatch(parent, el)
	if err != nil {
		return nil, err
	}
	return dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(detached)
}

func signEd25519(el *etree.Element, key ed25519.PrivateKey, certDER []byte) (*etree.Element, error) {
	id := el.SelectAttrValue("ID", "")
	if id == "" {
		return nil, fmt.Errorf("the element to sign has no ID")
	}
	canonical, err := c14n(el)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canonical)

	sig := etree.NewElement("ds:Signature")
	sig.CreateAttr("xmlns:ds", nsDSig)
	info := sig.CreateElement("ds:SignedInfo")
	info.CreateElement("ds:CanonicalizationMethod").CreateAttr("Algorithm", algExcC14N)
	info.CreateElement("ds:SignatureMethod").CreateAttr("Algorithm", keys.EdDSA.XML)
	ref := info.CreateElement("ds:Reference")
	ref.CreateAttr("URI", "#"+id)
	transforms := ref.CreateElement("ds:Transforms")
	transforms.CreateElement("ds:Transform").CreateAttr("Algorithm", algEnveloped)
	transforms.CreateElement("ds:Transform").CreateAttr("Algorithm", algExcC14N)
	ref.CreateElement("ds:DigestMethod").CreateAttr("Algorithm", algDigestSHA256)
	ref.CreateElement("ds:DigestValue").SetText(base64.StdEncoding.EncodeToString(sum[:]))

	signedInfo, err := c14n(info)
	if err != nil {
		return nil, err
	}
	value, err := keys.Sign(key, keys.EdDSA, signedInfo)
	if err != nil {
		return nil, err
	}
	sig.CreateElement("ds:SignatureValue").SetText(base64.StdEncoding.EncodeToString(value))
	sig.CreateElement("ds:KeyInfo").CreateElement("ds:X509Data").CreateElement("ds:X509Certificate").SetText(base64.StdEncoding.EncodeToString(certDER))
	return sig, nil
}

// ValidateSigned verifies the enveloped signature on el against cert and returns
// the element re-read from the signed bytes, so callers only ever see what was
// signed. It accepts RSA, ECDSA (r||s, as XML-DSig specifies) and Ed25519 certificates.
func ValidateSigned(el *etree.Element, cert *x509.Certificate) (*etree.Element, error) {
	if err := keys.CheckPublic(cert.PublicKey); err != nil {
		return nil, err
	}
	if err := rejectWeakDigests(el); err != nil {
		return nil, err
	}
	if sig := el.FindElement("./Signature"); sig != nil {
		if method := sig.FindElement("./SignedInfo/SignatureMethod"); method != nil && method.SelectAttrValue("Algorithm", "") == keys.EdDSA.XML {
			return validateEd25519(el, sig, cert)
		}
	}
	// goxmldsig checks ECDSA against ASN.1; XML-DSig signatures are r||s, so present it that way for the check.
	defer restoreSignatureValues(convertECDSAValues(el))
	validator := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	return validator.Validate(el)
}

// rejectWeakDigests refuses signatures and digests built on SHA-1, which the XML signature library would
// otherwise accept.
func rejectWeakDigests(el *etree.Element) error {
	for _, tag := range []string{"SignatureMethod", "DigestMethod"} {
		for _, m := range el.FindElements(".//" + tag) {
			if strings.Contains(strings.ToLower(m.SelectAttrValue("Algorithm", "")), "sha1") {
				return fmt.Errorf("SHA-1 signatures are not accepted")
			}
		}
	}
	return nil
}

type savedValue struct {
	el   *etree.Element
	text string
}

func restoreSignatureValues(saved []savedValue) {
	for _, s := range saved {
		s.el.SetText(s.text)
	}
}

func convertECDSAValues(el *etree.Element) []savedValue {
	var saved []savedValue
	for _, value := range el.FindElements(".//SignatureValue") {
		parent := value.Parent()
		if parent == nil {
			continue
		}
		method := parent.FindElement("./SignedInfo/SignatureMethod")
		if method == nil {
			continue
		}
		if alg, ok := keys.ByXML(method.SelectAttrValue("Algorithm", "")); !ok || (alg != keys.ES256 && alg != keys.ES384 && alg != keys.ES512) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(stripSpace(value.Text()))
		if err != nil || len(raw) == 0 || len(raw)%2 != 0 {
			continue
		} // leave it: validation will fail on it
		half := len(raw) / 2
		der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:half]), new(big.Int).SetBytes(raw[half:])})
		if err != nil {
			continue
		}
		saved = append(saved, savedValue{value, value.Text()})
		value.SetText(base64.StdEncoding.EncodeToString(der))
	}
	return saved
}

func stripSpace(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			out = append(out, c)
		}
	}
	return string(out)
}

// validateEd25519 is a deliberately narrow XML-DSig verifier: one Reference to
// the element itself, enveloped + exclusive-C14N transforms, SHA-2 digests.
func validateEd25519(el, sig *etree.Element, cert *x509.Certificate) (*etree.Element, error) {
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("the signature is Ed25519 but the registered certificate is not")
	}
	fail := func(why string) (*etree.Element, error) { return nil, fmt.Errorf("signature does not verify: %s", why) }
	if len(el.FindElements("./Signature")) != 1 {
		return fail("exactly one signature is required")
	}
	info := sig.FindElement("./SignedInfo")
	value := sig.FindElement("./SignatureValue")
	if info == nil || value == nil || len(sig.FindElements("./SignedInfo")) != 1 || len(sig.FindElements("./SignatureValue")) != 1 {
		return fail("malformed signature")
	}
	if cm := info.FindElement("./CanonicalizationMethod"); cm == nil || cm.SelectAttrValue("Algorithm", "") != algExcC14N {
		return fail("only exclusive canonicalization is supported")
	}
	refs := info.FindElements("./Reference")
	if len(refs) != 1 {
		return fail("exactly one reference is required")
	}
	ref := refs[0]
	id := el.SelectAttrValue("ID", "")
	if uri := ref.SelectAttrValue("URI", "x"); uri != "" && (id == "" || uri != "#"+id) {
		return fail("the signature does not cover this element")
	}

	raw, err := base64.StdEncoding.DecodeString(stripSpace(value.Text()))
	if err != nil {
		return fail("malformed signature value")
	}
	signedInfo, err := c14n(info)
	if err != nil {
		return nil, err
	}
	if err = keys.Verify(pub, keys.EdDSA, signedInfo, raw); err != nil {
		return nil, err
	}

	// The signature is genuine; now check the digest of what it covers.
	for _, t := range ref.FindElements("./Transforms/Transform") {
		if a := t.SelectAttrValue("Algorithm", ""); a != algEnveloped && a != algExcC14N {
			return fail("unsupported transform")
		}
	}
	dm := ref.FindElement("./DigestMethod")
	if dm == nil || dm.SelectAttrValue("Algorithm", "") != algDigestSHA256 {
		return fail("unsupported digest method")
	}
	digestValue := ref.FindElement("./DigestValue")
	if digestValue == nil {
		return fail("missing digest value")
	}
	want, err := base64.StdEncoding.DecodeString(stripSpace(digestValue.Text()))
	if err != nil {
		return fail("malformed digest")
	}
	parent, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}
	covered, err := etreeutils.NSDetatch(parent, el)
	if err != nil {
		return nil, err
	}
	for _, s := range covered.FindElements("./Signature") {
		covered.RemoveChild(s)
	}
	canonical, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(covered)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(canonical)
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return fail("the content was altered")
	}
	doc := etree.NewDocument()
	if err = doc.ReadFromBytes(canonical); err != nil {
		return nil, err
	}
	return doc.Root(), nil
}
