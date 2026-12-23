package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/keys"
)

// publicFromJWK rebuilds a verification key from a JWK using only the standard
// library, as an independent relying party would.
func publicFromJWK(t *testing.T, jwk map[string]any) crypto.PublicKey {
	t.Helper()
	b64 := func(k string) []byte {
		v, err := rawURL.DecodeString(jwk[k].(string))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	switch jwk["kty"] {
	case "RSA":
		return &rsa.PublicKey{N: new(big.Int).SetBytes(b64("n")), E: int(new(big.Int).SetBytes(b64("e")).Int64())}
	case "EC":
		curves := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}
		c := curves[jwk["crv"].(string)]
		if c == nil {
			t.Fatalf("curve %v", jwk["crv"])
		}
		if len(b64("x")) != (c.Params().BitSize+7)/8 || len(b64("y")) != (c.Params().BitSize+7)/8 {
			t.Fatal("JWK coordinates are not padded to the curve size")
		}
		return &ecdsa.PublicKey{Curve: c, X: new(big.Int).SetBytes(b64("x")), Y: new(big.Int).SetBytes(b64("y"))}
	case "OKP":
		if jwk["crv"] != "Ed25519" {
			t.Fatalf("crv %v", jwk["crv"])
		}
		return ed25519.PublicKey(b64("x"))
	}
	t.Fatalf("kty %v", jwk["kty"])
	return nil
}

func verifyJWS(t *testing.T, token string, pub crypto.PublicKey, alg string) bool {
	t.Helper()
	parts := strings.Split(token, ".")
	sig, err := rawURL.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte(parts[0] + "." + parts[1])
	switch alg {
	case "RS256":
		d := sha256.Sum256(msg)
		return rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, d[:], sig) == nil
	case "ES256", "ES384", "ES512":
		var sum []byte
		switch alg {
		case "ES256":
			d := sha256.Sum256(msg)
			sum = d[:]
		case "ES384":
			d := sha512.Sum384(msg)
			sum = d[:]
		case "ES512":
			d := sha512.Sum512(msg)
			sum = d[:]
		}
		half := len(sig) / 2
		return ecdsa.Verify(pub.(*ecdsa.PublicKey), sum, new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:]))
	case "EdDSA":
		return ed25519.Verify(pub.(ed25519.PublicKey), msg, sig)
	}
	return false
}

func TestIDTokensForEveryKeyType(t *testing.T) {
	want := map[string]struct{ alg, kty string }{"rsa": {"RS256", "RSA"}, "p256": {"ES256", "EC"}, "p384": {"ES384", "EC"}, "p521": {"ES512", "EC"}, "ed25519": {"EdDSA", "OKP"}}
	for kind, w := range want {
		t.Run(kind, func(t *testing.T) {
			key, err := keys.Generate(kind)
			if err != nil {
				t.Fatal(err)
			}
			token, err := SignIDToken(key, "kid-1", "https://sso.example.com", "client-1", "n", domain.User{ID: "u1", Username: "alice", DisplayName: "Alice"}, time.Now(), nil)
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(token, ".")
			var header map[string]string
			raw, _ := rawURL.DecodeString(parts[0])
			_ = json.Unmarshal(raw, &header)
			if header["alg"] != w.alg || header["kid"] != "kid-1" {
				t.Fatalf("header %v", header)
			}

			// the published JWK, serialized as the endpoint would, verifies the token
			encoded, _ := json.Marshal(PublicJWK(key.Public(), "kid-1"))
			var jwk map[string]any
			_ = json.Unmarshal(encoded, &jwk)
			if jwk["kty"] != w.kty || jwk["alg"] != w.alg || jwk["use"] != "sig" || jwk["kid"] != "kid-1" {
				t.Fatalf("jwk %v", jwk)
			}
			if _, leaked := jwk["d"]; leaked {
				t.Fatal("the private key leaked into the JWK")
			}
			pub := publicFromJWK(t, jwk)
			if !verifyJWS(t, token, pub, w.alg) {
				t.Fatal("an independent verifier rejects the token")
			}
			tampered := parts[0] + "." + rawURL.EncodeToString([]byte(`{"sub":"evil"}`)) + "." + parts[2]
			if verifyJWS(t, tampered, pub, w.alg) {
				t.Error("tampered token verified")
			}
		})
	}
	if PublicJWK(struct{}{}, "x") != nil {
		t.Error("unsupported key produced a JWK")
	}
}

func TestAccessTokenHashFollowsTheAlgorithm(t *testing.T) {
	const token = "access-token-value"
	s256, s384, s512 := sha256.Sum256([]byte(token)), sha512.Sum384([]byte(token)), sha512.Sum512([]byte(token))
	cases := []struct {
		alg  keys.Algorithm
		full []byte
	}{{keys.RS256, s256[:]}, {keys.ES256, s256[:]}, {keys.ES384, s384[:]}, {keys.ES512, s512[:]}, {keys.EdDSA, s512[:]}}
	for _, c := range cases {
		if got, want := AccessTokenHash(token, c.alg), rawURL.EncodeToString(c.full[:len(c.full)/2]); got != want {
			t.Errorf("%s: at_hash %s, want %s", c.alg.JWS, got, want)
		}
	}
}
