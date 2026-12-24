package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
)

// Sealed values are versioned authenticated ciphertext. sealedPrefix matches every version ("is this sealed?").
//
//	v1  sealed:v1:<base64 nonce||ciphertext>           the encryption key itself, AAD "nativesso-secret:<purpose>"
//	v2  sealed:v2:<key id>:<base64 nonce||ciphertext>  a subkey per kind of secret, and the id of the key that sealed it
//
// v1 values are still read; everything written now is v2, and a key rotation or protect-secrets rewrites v1 as v2. The key
// id (a short hash, not the key) turns "cannot decrypt" into "sealed with key a1b2c3d4, the current key is e5f6a7b8", and
// is what lets a later release hold two keys at once. The subkey is derived from the key and the kind of secret (the part of
// the purpose before the first colon), so a ciphertext made for one kind of secret does not open as another even before the
// associated data is checked.
const (
	sealedPrefix = "sealed:v"
	sealedV1     = "sealed:v1:"
	sealedV2     = "sealed:v2:"
)

// keyID identifies an encryption key without revealing it.
func keyID(key []byte) string {
	sum := sha256.Sum256(append([]byte("nativesso-key-id:"), key...))
	return hex.EncodeToString(sum[:4])
}

// subkey derives a 32-byte key for one kind of secret (HKDF-SHA256, a single output block).
func subkey(key []byte, kind string) []byte {
	extract := hmac.New(sha256.New, []byte("nativesso-subkey:v1"))
	extract.Write(key)
	expand := hmac.New(sha256.New, extract.Sum(nil))
	expand.Write([]byte("secret:" + kind))
	expand.Write([]byte{1})
	return expand.Sum(nil)
}

func secretKind(purpose string) string {
	kind, _, _ := strings.Cut(purpose, ":")
	return kind
}

func gcmFor(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Store) sealSecret(purpose, value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if len(s.encryptionKey) != 32 {
		return "", fmt.Errorf("NATIVESSO_ENCRYPTION_KEY is required to store %s", purpose)
	}
	aead, err := gcmFor(subkey(s.encryptionKey, secretKind(purpose)))
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", err
	}
	return sealedV2 + keyID(s.encryptionKey) + ":" + base64.StdEncoding.EncodeToString(append(nonce, aead.Seal(nil, nonce, []byte(value), []byte("nativesso-secret:"+purpose))...)), nil
}

func (s *Store) openSecret(purpose, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, sealedPrefix) {
		return "", fmt.Errorf("unprotected %s: run offline migration", purpose)
	}
	if len(s.encryptionKey) != 32 {
		return "", fmt.Errorf("NATIVESSO_ENCRYPTION_KEY is required to read the stored %s", purpose)
	}
	var encoded string
	key := s.encryptionKey
	switch {
	case strings.HasPrefix(stored, sealedV2):
		id, rest, ok := strings.Cut(strings.TrimPrefix(stored, sealedV2), ":")
		if !ok {
			return "", fmt.Errorf("stored %s is damaged", purpose)
		}
		if id != keyID(s.encryptionKey) {
			return "", fmt.Errorf("the stored %s was sealed with encryption key %s, but the current key is %s (is NATIVESSO_ENCRYPTION_KEY the current key?)", purpose, id, keyID(s.encryptionKey))
		}
		key, encoded = subkey(s.encryptionKey, secretKind(purpose)), rest
	case strings.HasPrefix(stored, sealedV1):
		encoded = strings.TrimPrefix(stored, sealedV1)
	default:
		return "", fmt.Errorf("stored %s has an unknown format", purpose)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	aead, err := gcmFor(key)
	if err != nil {
		return "", err
	}
	if len(raw) < aead.NonceSize() {
		return "", fmt.Errorf("stored %s is damaged", purpose)
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte("nativesso-secret:"+purpose))
	if err != nil {
		return "", fmt.Errorf("cannot decrypt the stored %s (is NATIVESSO_ENCRYPTION_KEY the current key?)", purpose)
	}
	return string(plain), nil
}

// SMTPSettings returns the email settings saved in the administration
// interface. An empty Host means none are saved.
func (s *Store) SMTPSettings(ctx context.Context) (domain.SMTPSettings, error) {
	var settings domain.SMTPSettings
	var updated sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT host,port,username,password,from_address,tls_mode,updated_at FROM smtp_settings WHERE id=1`).Scan(&settings.Host, &settings.Port, &settings.Username, &settings.Password, &settings.From, &settings.TLSMode, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SMTPSettings{}, nil
	}
	if err != nil {
		return domain.SMTPSettings{}, err
	}
	if updated.Valid {
		value := updated.Time
		settings.UpdatedAt = &value
	}
	if settings.Password, err = s.openSecret("SMTP password", settings.Password); err != nil {
		return domain.SMTPSettings{}, err
	}
	return settings, nil
}

// SaveSMTPSettings stores the email settings. The caller validates them. An
// empty Host clears the saved settings, so the environment applies again.
func (s *Store) SaveSMTPSettings(ctx context.Context, actorID string, settings domain.SMTPSettings, remote string) error {
	password, err := s.sealSecret("SMTP password", settings.Password)
	if err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO smtp_settings(id,host,port,username,password,from_address,tls_mode,updated_at) VALUES(1,$1,$2,$3,$4,$5,$6,$7) ON CONFLICT(id) DO UPDATE SET host=$1,port=$2,username=$3,password=$4,from_address=$5,tls_mode=$6,updated_at=$7`), settings.Host, settings.Port, settings.Username, password, settings.From, settings.TLSMode, time.Now().UTC()); err != nil {
		return err
	}
	event := "smtp.settings_changed"
	if settings.Host == "" {
		event = "smtp.settings_cleared"
	}
	return s.Audit(ctx, actorID, event, remote, map[string]any{"host": settings.Host, "port": settings.Port, "from": settings.From, "tls_mode": settings.TLSMode, "username": settings.Username})
}
