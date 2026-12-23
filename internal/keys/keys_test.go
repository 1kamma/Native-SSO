package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

var kinds = map[string]Algorithm{"rsa": RS256, "p256": ES256, "p384": ES384, "p521": ES512, "ed25519": EdDSA}

func TestSignVerifyEveryKind(t *testing.T) {
	msg := []byte("the signed message")
	for kind, want := range kinds {
		t.Run(kind, func(t *testing.T) {
			key, err := Generate(kind)
			if err != nil {
				t.Fatal(err)
			}
			alg, err := For(key.Public())
			if err != nil || alg != want {
				t.Fatalf("algorithm %v, want %v (%v)", alg, want, err)
			}
			sig, err := Sign(key, alg, msg)
			if err != nil {
				t.Fatal(err)
			}
			if err = Verify(key.Public(), alg, msg, sig); err != nil {
				t.Fatalf("own signature rejected: %v", err)
			}
			if err = Verify(key.Public(), alg, []byte("another message"), sig); err == nil {
				t.Error("signature verified for another message")
			}
			bad := append([]byte{}, sig...)
			bad[len(bad)-1] ^= 1
			if err = Verify(key.Public(), alg, msg, bad); err == nil {
				t.Error("corrupted signature accepted")
			}
			if err = Verify(key.Public(), alg, msg, sig[:len(sig)-1]); err == nil {
				t.Error("truncated signature accepted")
			}
			// PEM round trip keeps the key
			encoded, err := MarshalPrivate(key)
			if err != nil {
				t.Fatal(err)
			}
			back, err := ParsePrivate(encoded)
			if err != nil || !Matches(back, key.Public()) {
				t.Fatalf("round trip: %v", err)
			}
			if kind == "rsa" && !strings.Contains(encoded, "RSA PRIVATE KEY") {
				t.Error("RSA keys keep the PKCS#1 form")
			}
			if kind != "rsa" && !strings.Contains(encoded, "BEGIN PRIVATE KEY") {
				t.Error("other keys use PKCS#8")
			}
			t.Logf("%s signature is %d bytes", Describe(key.Public()), len(sig))
		})
	}
}

func TestECDSASignaturesAreFixedWidth(t *testing.T) {
	for kind, size := range map[string]int{"p256": 64, "p384": 96, "p521": 132} {
		key, _ := Generate(kind)
		alg, _ := For(key.Public())
		for i := 0; i < 20; i++ { // r or s with leading zero bytes must still pad to full width
			sig, err := Sign(key, alg, []byte{byte(i)})
			if err != nil || len(sig) != size {
				t.Fatalf("%s: %d bytes (%v), want %d", kind, len(sig), err, size)
			}
		}
	}
}

func TestPrivateKeyRules(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := ParsePrivate(string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)}))); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("1024-bit RSA accepted: %v", err)
	}
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(p224)
	if _, err := ParsePrivate(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))); err == nil {
		t.Error("P-224 accepted")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ = x509.MarshalECPrivateKey(p384) // SEC 1 form
	if k, err := ParsePrivate(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))); err != nil || Describe(k.Public()) != "ECDSA P-384" {
		t.Errorf("SEC 1 P-384: %v", err)
	}
	for _, bad := range []string{"", "junk", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----", "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----"} {
		if _, err := ParsePrivate(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := Generate("dsa"); err == nil {
		t.Error("unknown kind generated")
	}
	// algorithms do not cross over
	rk, _ := Generate("rsa")
	ek, _ := Generate("ed25519")
	if _, err := Sign(rk, EdDSA, []byte("x")); err == nil {
		t.Error("RSA signed as EdDSA")
	}
	sig, _ := Sign(ek, EdDSA, []byte("x"))
	if err := Verify(rk.Public(), EdDSA, []byte("x"), sig); err == nil {
		t.Error("EdDSA verified with an RSA key")
	}
	var _ crypto.Signer = rk
}

func TestByXML(t *testing.T) {
	for _, a := range []Algorithm{RS256, ES256, ES384, ES512, EdDSA} {
		if got, ok := ByXML(a.XML); !ok || got != a {
			t.Errorf("%s not found", a.XML)
		}
	}
	if _, ok := ByXML("http://www.w3.org/2000/09/xmldsig#rsa-sha1"); ok {
		t.Error("SHA-1 accepted")
	}
}
