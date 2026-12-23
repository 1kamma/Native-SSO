package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"testing"
)

func TestRegistrationAndAssertionES256(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	challenge := base64.RawURLEncoding.EncodeToString([]byte("registration-challenge-value"))
	origin, rpID := "https://sso.example.com", "sso.example.com"
	credentialID := []byte("credential-id-123")
	publicKey := cborMap([]cborPair{{cborInt(1), cborInt(2)}, {cborInt(3), cborInt(-7)}, {cborInt(-1), cborInt(1)}, {cborInt(-2), cborBytes(pad32(private.X.Bytes()))}, {cborInt(-3), cborBytes(pad32(private.Y.Bytes()))}})
	authData := registrationAuthData(rpID, credentialID, publicKey)
	attestation := cborMap([]cborPair{{cborText("fmt"), cborText("none")}, {cborText("attStmt"), cborMap(nil)}, {cborText("authData"), cborBytes(authData)}})
	client := []byte(`{"type":"webauthn.create","challenge":"` + challenge + `","origin":"` + origin + `","crossOrigin":false}`)
	response, _ := json.Marshal(map[string]any{"id": base64.RawURLEncoding.EncodeToString(credentialID), "rawId": base64.RawURLEncoding.EncodeToString(credentialID), "type": "public-key", "response": map[string]any{"clientDataJSON": base64.RawURLEncoding.EncodeToString(client), "attestationObject": base64.RawURLEncoding.EncodeToString(attestation), "transports": []string{"internal"}}})
	credential, err := VerifyRegistration(response, challenge, origin, rpID)
	if err != nil {
		t.Fatal(err)
	}
	if credential.Algorithm != -7 || credential.ID != base64.RawURLEncoding.EncodeToString(credentialID) {
		t.Fatalf("credential: %#v", credential)
	}

	loginChallenge := base64.RawURLEncoding.EncodeToString([]byte("authentication-challenge"))
	loginClient := []byte(`{"type":"webauthn.get","challenge":"` + loginChallenge + `","origin":"` + origin + `","crossOrigin":false}`)
	assertionAuth := assertionAuthData(rpID, 2)
	clientHash := sha256.Sum256(loginClient)
	signed := append(append([]byte(nil), assertionAuth...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	assertionJSON, _ := json.Marshal(map[string]any{"id": credential.ID, "rawId": credential.ID, "type": "public-key", "response": map[string]any{"clientDataJSON": base64.RawURLEncoding.EncodeToString(loginClient), "authenticatorData": base64.RawURLEncoding.EncodeToString(assertionAuth), "signature": base64.RawURLEncoding.EncodeToString(signature), "userHandle": base64.RawURLEncoding.EncodeToString([]byte("user-1"))}})
	assertion, err := ParseAssertion(assertionJSON)
	if err != nil {
		t.Fatal(err)
	}
	count, err := VerifyAssertion(assertion, Credential{ID: credential.ID, PublicKey: credential.PublicKey, Algorithm: credential.Algorithm, SignCount: 1}, loginChallenge, origin, rpID, "user-1")
	if err != nil || count != 2 {
		t.Fatalf("assertion count=%d err=%v", count, err)
	}
	if _, err = VerifyAssertion(assertion, Credential{ID: credential.ID, PublicKey: credential.PublicKey, Algorithm: credential.Algorithm, SignCount: 2}, loginChallenge, origin, rpID, "user-1"); err == nil {
		t.Fatal("accepted a replayed signature counter")
	}
	if _, err = VerifyAssertion(assertion, credential, "wrong-challenge", origin, rpID, "user-1"); err == nil {
		t.Fatal("accepted the wrong challenge")
	}
}

func TestRelyingPartyUsesOriginAndHostname(t *testing.T) {
	origin, id, err := RelyingParty("https://sso.example.com:8443/issuer")
	if err != nil || origin != "https://sso.example.com:8443" || id != "sso.example.com" {
		t.Fatalf("origin=%q id=%q err=%v", origin, id, err)
	}
}

func registrationAuthData(rpID string, credentialID, publicKey []byte) []byte {
	hash := sha256.Sum256([]byte(rpID))
	result := append([]byte(nil), hash[:]...)
	result = append(result, 0x45, 0, 0, 0, 1)
	result = append(result, make([]byte, 16)...)
	length := make([]byte, 2)
	binary.BigEndian.PutUint16(length, uint16(len(credentialID)))
	result = append(result, length...)
	result = append(result, credentialID...)
	return append(result, publicKey...)
}
func assertionAuthData(rpID string, count uint32) []byte {
	hash := sha256.Sum256([]byte(rpID))
	result := append([]byte(nil), hash[:]...)
	result = append(result, 0x05, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(result[33:37], count)
	return result
}
func pad32(value []byte) []byte {
	result := make([]byte, 32)
	copy(result[32-len(value):], value)
	return result
}

type cborPair struct{ key, value []byte }

func cborHead(major byte, value uint64) []byte {
	if value < 24 {
		return []byte{major<<5 | byte(value)}
	}
	if value < 256 {
		return []byte{major<<5 | 24, byte(value)}
	}
	panic("test CBOR value too large")
}
func cborInt(value int64) []byte {
	if value >= 0 {
		return cborHead(0, uint64(value))
	}
	return cborHead(1, uint64(-1-value))
}
func cborBytes(value []byte) []byte { return append(cborHead(2, uint64(len(value))), value...) }
func cborText(value string) []byte  { return append(cborHead(3, uint64(len(value))), []byte(value)...) }
func cborMap(values []cborPair) []byte {
	result := cborHead(5, uint64(len(values)))
	for _, value := range values {
		result = append(result, value.key...)
		result = append(result, value.value...)
	}
	return result
}
