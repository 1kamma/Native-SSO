package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func newKeyedStore(key string) *Store {
	s := &Store{}
	s.SetEncryptionKey([]byte(key))
	return s
}

// C-12: sealed values carry the id of the key that made them and use a subkey per kind of secret.
func TestSealedValuesCarryAKeyIDAndUseSubkeys(t *testing.T) {
	a := newKeyedStore("0123456789abcdef0123456789abcdef")
	sealed, err := a.sealSecret("RADIUS source:r1", "s3cret-value")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, sealedV2+keyID(a.encryptionKey)+":") {
		t.Fatalf("not a v2 value with this key's id: %.40s", sealed)
	}
	if got, err := a.openSecret("RADIUS source:r1", sealed); err != nil || got != "s3cret-value" {
		t.Fatalf("open: %q %v", got, err)
	}
	// the wrong key is named, not just "cannot decrypt"
	b := newKeyedStore("fedcba9876543210fedcba9876543210")
	if _, err = b.openSecret("RADIUS source:r1", sealed); err == nil || !strings.Contains(err.Error(), keyID(a.encryptionKey)) || !strings.Contains(err.Error(), keyID(b.encryptionKey)) {
		t.Errorf("the error does not name both key ids: %v", err)
	}
	// another row or another kind of secret does not open it
	if _, err = a.openSecret("RADIUS source:r2", sealed); err == nil {
		t.Error("a value opened for another row")
	}
	if _, err = a.openSecret("RADIUS client:r1", sealed); err == nil {
		t.Error("a value opened as another kind of secret")
	}
	// subkeys differ per kind and are not the key itself
	if string(subkey(a.encryptionKey, "SMTP password")) == string(subkey(a.encryptionKey, "LDAP bind")) || string(subkey(a.encryptionKey, "x")) == string(a.encryptionKey) {
		t.Error("subkeys are not separated")
	}
	// the format written by earlier releases still opens, and is replaced by v2 on the next write
	legacy := legacySeal(t, a.encryptionKey, "LDAP bind:l1", "old-password")
	if got, err := a.openSecret("LDAP bind:l1", legacy); err != nil || got != "old-password" {
		t.Fatalf("a v1 value: %q %v", got, err)
	}
}

func legacySeal(t *testing.T, key []byte, purpose, value string) string {
	t.Helper()
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return sealedV1 + base64.StdEncoding.EncodeToString(append(nonce, aead.Seal(nil, nonce, []byte(value), []byte("nativesso-secret:"+purpose))...))
}

// C-12: a CA's key, its key file and its signing-service token are sealed as different kinds, so one cannot stand in for
// another; blobs in the older format (one shared associated data) still open as what they were.
func TestCAKeyAndTokenCannotBeSwapped(t *testing.T) {
	s := newKeyedStore("0123456789abcdef0123456789abcdef")
	key, err := s.sealCAKey("ca1", []byte("-----BEGIN PRIVATE KEY-----"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.sealCAToken("ca1", []byte("signing-token"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.openCAToken("ca1", key); err == nil {
		t.Error("a CA key opened as a signing-service token")
	}
	if _, err = s.openCAKey("ca1", token); err == nil {
		t.Error("a signing-service token opened as a CA key")
	}
	if _, err = s.openCAKey("ca2", key); err == nil {
		t.Error("a CA key opened for another CA")
	}
	file, _ := s.sealCAKeyFile("ca1", []byte("pem"))
	if _, err = s.openCAKey("ca1", strings.TrimSpace(strings.TrimPrefix(string(file), caKeyFileMagic))); err == nil {
		t.Error("a key file's contents opened as the database key")
	}
	if got, err := s.openCAKey("ca1", key); err != nil || !strings.Contains(string(got), "PRIVATE KEY") {
		t.Errorf("the key does not open as itself: %v", err)
	}
	// the older format: a bare base64 blob, associated data "nativesso-pki-ca:<id>"
	block, _ := aes.NewCipher(s.encryptionKey)
	aead, _ := cipher.NewGCM(block)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	old := base64.StdEncoding.EncodeToString(append(nonce, aead.Seal(nil, nonce, []byte("old key"), []byte("nativesso-pki-ca:ca1"))...))
	if got, err := s.openCAKey("ca1", old); err != nil || string(got) != "old key" {
		t.Errorf("an older CA key: %q %v", got, err)
	}
	if got, err := s.openCAToken("ca1", old); err != nil || string(got) != "old key" {
		t.Errorf("an older token: %q %v", got, err)
	}
}
