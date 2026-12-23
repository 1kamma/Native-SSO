// Package keys is the one place that knows which signing keys NativeSSO accepts
// and how they sign: RSA (2048 bits or more), ECDSA on P-256, P-384 and P-521,
// and Ed25519. SAML and OIDC both build on it.
package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
)

// MinRSABits is the smallest RSA private key accepted.
const MinRSABits = 2048

// Algorithm names a signature scheme in the vocabularies SAML (XML-DSig) and JOSE use.
type Algorithm struct {
	JWS  string      // JOSE "alg"
	XML  string      // XML-DSig / SAML redirect SigAlg URI
	Hash crypto.Hash // message hash; 0 for Ed25519, which signs the message itself
}

var (
	RS256 = Algorithm{"RS256", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", crypto.SHA256}
	ES256 = Algorithm{"ES256", "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", crypto.SHA256}
	ES384 = Algorithm{"ES384", "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", crypto.SHA384}
	ES512 = Algorithm{"ES512", "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512", crypto.SHA512}
	EdDSA = Algorithm{"EdDSA", "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519", 0}
)

// ByXML finds the algorithm for an XML-DSig / SigAlg URI.
func ByXML(uri string) (Algorithm, bool) {
	for _, a := range []Algorithm{RS256, ES256, ES384, ES512, EdDSA} {
		if a.XML == uri {
			return a, true
		}
	}
	return Algorithm{}, false
}

// For picks the algorithm a key signs with. ECDSA keys use the hash that matches
// their curve, as JOSE requires (ES256/P-256, ES384/P-384, ES512/P-521).
func For(pub crypto.PublicKey) (Algorithm, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return RS256, nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return ES256, nil
		case elliptic.P384():
			return ES384, nil
		case elliptic.P521():
			return ES512, nil
		}
		return Algorithm{}, fmt.Errorf("unsupported elliptic curve: use P-256, P-384 or P-521")
	case ed25519.PublicKey:
		return EdDSA, nil
	}
	return Algorithm{}, fmt.Errorf("unsupported key type: use RSA, ECDSA (P-256, P-384, P-521) or Ed25519")
}

// CheckPublic reports whether a public key (for example a certificate's) is of a supported kind.
func CheckPublic(pub crypto.PublicKey) error {
	if k, ok := pub.(*rsa.PublicKey); ok && k.N.BitLen() < MinRSABits {
		return fmt.Errorf("the RSA key must be at least %d bits", MinRSABits)
	}
	_, err := For(pub)
	return err
}

// Describe names a key for display, for example "RSA 2048", "ECDSA P-384" or "Ed25519".
func Describe(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "unsupported"
}

// ParsePrivate reads a PEM private key: PKCS#1 ("RSA PRIVATE KEY"), SEC 1
// ("EC PRIVATE KEY") or PKCS#8 ("PRIVATE KEY"). Encrypted keys, RSA keys under
// 2048 bits and curves other than P-256, P-384 and P-521 are refused.
func ParsePrivate(pemText string) (crypto.Signer, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if block == nil {
		return nil, fmt.Errorf("the private key must be PEM encoded")
	}
	if strings.Contains(block.Type, "ENCRYPTED") {
		return nil, fmt.Errorf("encrypted private keys are not supported: remove the passphrase first")
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported private key type %q", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported private key")
	}
	if k, isRSA := signer.(*rsa.PrivateKey); isRSA && k.N.BitLen() < MinRSABits {
		return nil, fmt.Errorf("the RSA key must be at least %d bits", MinRSABits)
	}
	if _, err = For(signer.Public()); err != nil {
		return nil, err
	}
	return signer, nil
}

// MarshalPrivate encodes a key as PEM. RSA keys keep the PKCS#1 form NativeSSO has always stored; others use PKCS#8.
func MarshalPrivate(signer crypto.Signer) (string, error) {
	if k, ok := signer.(*rsa.PrivateKey); ok {
		return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})), nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// Matches reports whether a private key belongs to a public key.
func Matches(signer crypto.Signer, pub crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	e, ok := signer.Public().(equaler)
	return ok && e.Equal(pub)
}

// Kind is a key type an operator can ask NativeSSO to generate.
type Kind struct{ ID, Label string }

// Kinds lists the generatable key types, in the order a selector shows them.
var Kinds = []Kind{{"rsa", "RSA 2048"}, {"p256", "ECDSA P-256"}, {"p384", "ECDSA P-384"}, {"p521", "ECDSA P-521"}, {"ed25519", "Ed25519"}}

// Generate makes a new key: "rsa" (2048 bits), "p256", "p384", "p521" or "ed25519".
func Generate(kind string) (crypto.Signer, error) {
	switch kind {
	case "rsa":
		return rsa.GenerateKey(rand.Reader, MinRSABits)
	case "p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "p521":
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	return nil, fmt.Errorf("unknown key kind %q", kind)
}

func digest(h crypto.Hash, msg []byte) []byte {
	hash := h.New()
	hash.Write(msg)
	return hash.Sum(nil)
}

type ecdsaSig struct{ R, S *big.Int }

// Sign signs msg. ECDSA signatures are the fixed-width r||s form XML-DSig and JOSE use, not ASN.1.
func Sign(signer crypto.Signer, alg Algorithm, msg []byte) ([]byte, error) {
	switch pub := signer.Public().(type) {
	case *rsa.PublicKey:
		if alg != RS256 {
			return nil, fmt.Errorf("an RSA key signs with RS256")
		}
		return signer.Sign(rand.Reader, digest(alg.Hash, msg), alg.Hash)
	case *ecdsa.PublicKey:
		want, err := For(pub)
		if err != nil || alg != want {
			return nil, fmt.Errorf("an %s key signs with %s", Describe(pub), want.JWS)
		}
		der, err := signer.Sign(rand.Reader, digest(alg.Hash, msg), alg.Hash)
		if err != nil {
			return nil, err
		}
		var rs ecdsaSig
		if _, err = asn1.Unmarshal(der, &rs); err != nil {
			return nil, err
		}
		size := (pub.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		rs.R.FillBytes(out[:size])
		rs.S.FillBytes(out[size:])
		return out, nil
	case ed25519.PublicKey:
		if alg != EdDSA {
			return nil, fmt.Errorf("an Ed25519 key signs with EdDSA")
		}
		return signer.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	return nil, fmt.Errorf("unsupported key type")
}

// Verify checks a signature made by Sign. The key must be of the kind the algorithm names; any supported ECDSA curve may pair with any ECDSA hash.
func Verify(pub crypto.PublicKey, alg Algorithm, msg, sig []byte) error {
	bad := fmt.Errorf("signature does not verify")
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if alg != RS256 {
			return fmt.Errorf("the algorithm does not fit an RSA key")
		}
		if rsa.VerifyPKCS1v15(k, alg.Hash, digest(alg.Hash, msg), sig) != nil {
			return bad
		}
		return nil
	case *ecdsa.PublicKey:
		if alg != ES256 && alg != ES384 && alg != ES512 {
			return fmt.Errorf("the algorithm does not fit an ECDSA key")
		}
		if err := CheckPublic(k); err != nil {
			return err
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return bad
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(k, digest(alg.Hash, msg), r, s) {
			return bad
		}
		return nil
	case ed25519.PublicKey:
		if alg != EdDSA {
			return fmt.Errorf("the algorithm does not fit an Ed25519 key")
		}
		if len(k) != ed25519.PublicKeySize || !ed25519.Verify(k, msg, sig) {
			return bad
		}
		return nil
	}
	return fmt.Errorf("unsupported key type")
}
