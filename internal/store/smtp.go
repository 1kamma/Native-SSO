package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
)

// sealedPrefix identifies versioned authenticated ciphertext.
const sealedPrefix = "sealed:v1:"

func (s *Store) sealSecret(purpose, value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if len(s.encryptionKey) != 32 {
		return "", fmt.Errorf("NATIVESSO_ENCRYPTION_KEY is required to store %s", purpose)
	}
	block, err := aes.NewCipher(s.encryptionKey)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", err
	}
	return sealedPrefix + base64.StdEncoding.EncodeToString(append(nonce, aead.Seal(nil, nonce, []byte(value), []byte("nativesso-secret:"+purpose))...)), nil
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
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, sealedPrefix))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(s.encryptionKey)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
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
