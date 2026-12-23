package mfa

import (
	"encoding/base32"
	"testing"
	"time"
)

func TestRFC6238SHA1Vector(t *testing.T) {
	secret := []byte("12345678901234567890")
	if got := Code(secret, time.Unix(59, 0)); got != "287082" {
		t.Fatalf("unexpected six-digit code %q", got)
	}
	counter, ok := Verify(secret, "287082", time.Unix(59, 0))
	if !ok || counter != 1 {
		t.Fatalf("verification failed: %d %v", counter, ok)
	}
}

func TestGeneratedSecretAndURI(t *testing.T) {
	raw, encoded, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	if err != nil || string(decoded) != string(raw) {
		t.Fatal("secret did not round trip")
	}
	if uri := ProvisioningURI("NativeSSO", "alice", encoded); len(uri) < 40 || uri[:15] != "otpauth://totp/" {
		t.Fatalf("unexpected URI %q", uri)
	}
}
