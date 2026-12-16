package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"nativesso/internal/domain"
)

func TestIDTokenSignatureAndClaims(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil { t.Fatal(err) }
	now := time.Unix(1_800_000_000, 0).UTC()
	token, err := SignIDToken(key, "key-1", "https://sso.example.com", "client-1", "nonce-1", domain.User{ID: "user-1", Username: "alice", DisplayName: "Alice", Email: "alice@example.com"}, now, map[string]any{"groups": []string{"staff"}, "sub": "evil"})
	if err != nil { t.Fatal(err) }
	parts := strings.Split(token, ".")
	if len(parts) != 3 { t.Fatalf("invalid JWT %q", token) }
	unsigned := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rawURL.DecodeString(parts[2])
	if err != nil { t.Fatal(err) }
	if err = rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil { t.Fatal(err) }
	payload, err := rawURL.DecodeString(parts[1])
	if err != nil { t.Fatal(err) }
	var claims map[string]any
	if err = json.Unmarshal(payload, &claims); err != nil { t.Fatal(err) }
	if claims["iss"] != "https://sso.example.com" || claims["sub"] != "user-1" || claims["nonce"] != "nonce-1" { t.Fatalf("unexpected claims %#v", claims) }
}

func TestNormalizeScopes(t *testing.T) {
	got, err := NormalizeScopes("openid profile profile email")
	if err != nil || got != "openid profile email" { t.Fatalf("unexpected scopes %q %v", got, err) }
	if _, err = NormalizeScopes("profile"); err == nil { t.Fatal("accepted request without openid") }
	if _, err = NormalizeScopes("openid admin"); err == nil { t.Fatal("accepted unsupported scope") }
}
