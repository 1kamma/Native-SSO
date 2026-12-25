package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// The registry covers every persisted secret using sealSecret or sealCAKey.
// Identifiers and predicates are constants. No request data becomes SQL.
type protectedField struct {
	table, id, column, purpose, condition string
}

var protectedFields = []protectedField{
	{"smtp_settings", "id", "password", "SMTP password", ""},
	{"oidc_signing_keys", "kid", "private_key_pem", "OIDC key", ""},
	{"saml_idp_keys", "id", "private_key_pem", "SAML key", ""},
	{"saml_idp_staged", "id", "private_key_pem", "SAML key", ""},
	{"ldap_sources", "id", "bind_password", "LDAP bind", ""},
	{"radius_sources", "id", "shared_secret", "RADIUS source", ""},
	{"radius_clients", "id", "shared_secret", "RADIUS client", ""},
	{"scim_sources", "id", "token", "SCIM source", ""},
	{"social_sources", "id", "client_secret", "Social client", ""},
	{"notification_rules", "id", "secret", "Webhook rule", ""},
	{"webhook_outbox", "id", "secret", "Webhook delivery", ""},
	// Every queued body is sealed (see EnqueueEmail); messages queued before that are plain text and are left alone.
	{"email_outbox", "id", "body", "Recovery email", "body LIKE 'sealed:v%'"},
	// Webhook URLs are credentials for chat services; older plain ones are left as they are.
	{"notification_rules", "id", "target", "Webhook rule target", "channel='webhook' AND target LIKE 'sealed:v%'"},
	{"webhook_outbox", "id", "url", "Webhook delivery url", "url LIKE 'sealed:v%'"},
	{"pki_cas", "id", "key_data", "", "key_backend='software' AND NOT EXISTS (SELECT 1 FROM pki_ca_external e WHERE e.ca_id=pki_cas.id)"},
	{"pki_ca_external", "ca_id", "token_sealed", "CA token", ""},
	{"app_scim_targets", "(app_kind || ':' || app_id)", "token", "App SCIM token", ""},
}

func fieldPurpose(purpose, id string) string {
	if purpose == "SMTP password" {
		return purpose
	} // v1 records predate row binding
	return purpose + ":" + id
}

func (s *Store) verifyGeneration(ctx context.Context, tx *sql.Tx) (bool, error) {
	var marker string
	err := tx.QueryRowContext(ctx, "SELECT key_check FROM encryption_state WHERE id=1").Scan(&marker)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	check, err := s.openSecret("database key", marker)
	if err != nil || !strings.HasPrefix(marker, sealedPrefix) || check != "NativeSSO" {
		return false, fmt.Errorf("NATIVESSO_ENCRYPTION_KEY does not match the database")
	}
	return true, nil
}

// CheckEncryptionKey rejects stale or missing keys before a role starts.
// Legacy databases with credentials require an explicit offline conversion.
func (s *Store) CheckEncryptionKey(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	present, err := s.verifyGeneration(ctx, tx)
	if err != nil || present {
		return err
	}
	for _, f := range protectedFields {
		q := "SELECT 1 FROM " + f.table + " WHERE " + f.column + "<>''"
		if f.condition != "" {
			q += " AND " + f.condition
		}
		var one int
		err = tx.QueryRowContext(ctx, q+" LIMIT 1").Scan(&one)
		if err == nil {
			return fmt.Errorf("existing secrets require offline migration with admin protect-secrets")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	var one int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM user_mfa LIMIT 1").Scan(&one)
	if err == nil {
		return fmt.Errorf("existing MFA requires offline migration with admin protect-secrets")
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if len(s.encryptionKey) == 0 {
		return nil
	}
	marker, err := s.sealSecret("database key", "NativeSSO")
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query("INSERT INTO encryption_state(id,key_check) VALUES(1,$1) ON CONFLICT(id) DO NOTHING"), marker); err != nil {
		return err
	}
	if present, err = s.verifyGeneration(ctx, tx); err != nil {
		return err
	}
	if !present {
		return errors.New("failed to register encryption key")
	}
	return tx.Commit()
}

func (s *Store) saveGeneration(ctx context.Context, tx *sql.Tx) error {
	marker, err := s.sealSecret("database key", "NativeSSO")
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, s.query("INSERT INTO encryption_state(id,key_check) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET key_check=excluded.key_check"), marker)
	return err
}

// ProtectSecrets is the explicit upgrade path from legacy plaintext fields.
func (s *Store) ProtectSecrets(ctx context.Context) (int, error) {
	return s.migrateSecrets(ctx, s.encryptionKey, "security.secrets_migrated")
}

func (s *Store) RotateEncryptionKey(ctx context.Context, newKey []byte) (int, error) {
	if bytes.Equal(newKey, s.encryptionKey) {
		return 0, errors.New("the replacement encryption key must be different")
	}
	return s.migrateSecrets(ctx, newKey, "security.encryption_key_rotated")
}

// Caller must hold the exclusive maintenance lock. Stage all replacements
// before writing any rows. Never keep plaintext or keys in the audit log.
func (s *Store) migrateSecrets(ctx context.Context, newKey []byte, event string) (int, error) {
	if len(s.encryptionKey) != 32 || len(newKey) != 32 {
		return 0, errors.New("current and replacement encryption keys must be 32 bytes")
	}
	next := &Store{encryptionKey: newKey, dialect: s.dialect}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	registered, err := s.verifyGeneration(ctx, tx)
	if err != nil {
		return 0, err
	}
	type replacement struct {
		query string
		args  []any
	}
	var pending []replacement
	counts := map[string]int{}
	rows, err := tx.QueryContext(ctx, "SELECT user_id,totp_ciphertext,totp_nonce,pending_ciphertext,pending_nonce FROM user_mfa")
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var user string
		var ct, nonce, pc, pn []byte
		if err = rows.Scan(&user, &ct, &nonce, &pc, &pn); err != nil {
			rows.Close()
			return 0, err
		}
		for _, v := range []struct {
			kind string
			c, n []byte
		}{{"totp", ct, nonce}, {"pending", pc, pn}} {
			if len(v.c) == 0 && len(v.n) == 0 {
				continue
			}
			raw, e := s.decryptMFASecret(user, v.c, v.n)
			if e != nil {
				rows.Close()
				return 0, fmt.Errorf("MFA %s: %w", v.kind, e)
			}
			c, n, e := next.encryptMFASecret(user, raw)
			clear(raw)
			if e != nil {
				rows.Close()
				return 0, e
			}
			pending = append(pending, replacement{"UPDATE user_mfa SET " + v.kind + "_ciphertext=$1," + v.kind + "_nonce=$2 WHERE user_id=$3", []any{c, n, user}})
			counts[v.kind]++
		}
	}
	if err = rows.Err(); err != nil {
		return 0, err
	}
	for _, f := range protectedFields {
		q := "SELECT CAST(" + f.id + " AS TEXT)," + f.column + " FROM " + f.table
		if f.condition != "" {
			q += " WHERE " + f.condition
		}
		rows, err = tx.QueryContext(ctx, q)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var id, stored, updated string
			if err = rows.Scan(&id, &stored); err != nil {
				rows.Close()
				return 0, err
			}
			if f.purpose == "" || f.purpose == "CA token" {
				var raw []byte
				if f.purpose == "" {
					raw, err = s.openCAKey(id, stored)
				} else {
					raw, err = s.openCAToken(id, stored)
				}
				if err == nil {
					if f.purpose == "" {
						updated, err = next.sealCAKey(id, raw)
					} else {
						updated, err = next.sealCAToken(id, raw)
					}
					clear(raw)
				}
			} else {
				if stored == "" {
					continue
				}
				purpose := fieldPurpose(f.purpose, id)
				var raw string
				if !registered && event == "security.secrets_migrated" && !strings.HasPrefix(stored, sealedPrefix) {
					raw = stored
				} else {
					raw, err = s.openSecret(purpose, stored)
				}
				if err == nil {
					updated, err = next.sealSecret(purpose, raw)
				}
			}
			if err != nil {
				rows.Close()
				return 0, fmt.Errorf("migration of %s failed: %w", f.table, err)
			}
			pending = append(pending, replacement{"UPDATE " + f.table + " SET " + f.column + "=$1 WHERE CAST(" + f.id + " AS TEXT)=$2", []any{updated, id}})
			counts[f.table]++
		}
		if err = rows.Err(); err != nil {
			return 0, err
		}
	}
	// File-backend CA keys live outside the database. Their replacements (sealed with the new key) are staged next to them
	// and moved into place only after the database commit; readCAKeyFile falls back to the staged copy if that step is
	// interrupted.
	type stagedFile struct{ path, temp string }
	var staged []stagedFile
	defer func() {
		for _, f := range staged {
			os.Remove(f.temp) // after a successful rename the temp name is gone; after a failure it is cleaned up
		}
	}()
	fileRows, err := tx.QueryContext(ctx, "SELECT id,key_data FROM pki_cas WHERE key_backend='file'")
	if err != nil {
		return 0, err
	}
	type fileCA struct{ id, path string }
	var fileCAs []fileCA
	for fileRows.Next() {
		var f fileCA
		if err = fileRows.Scan(&f.id, &f.path); err != nil {
			fileRows.Close()
			return 0, err
		}
		fileCAs = append(fileCAs, f)
	}
	fileRows.Close()
	for _, f := range fileCAs {
		pem, e := s.readCAKeyFile(f.id, f.path)
		if e != nil {
			return 0, fmt.Errorf("migration of the key file of CA %s failed: %w", f.id, e)
		}
		sealed, e := next.sealCAKeyFile(f.id, pem)
		clear(pem)
		if e != nil {
			return 0, e
		}
		temp := f.path + ".rotating"
		if e = writeStagedFile(temp, sealed); e != nil {
			return 0, fmt.Errorf("stage the key file of CA %s: %w", f.id, e)
		}
		staged = append(staged, stagedFile{f.path, temp})
		counts["ca_key_files"]++
		pending = append(pending, replacement{})
	}
	for _, update := range pending {
		if update.query == "" {
			continue // a staged key file, counted but not a database row
		}
		result, err := tx.ExecContext(ctx, s.query(update.query), update.args...)
		if err != nil {
			return 0, err
		}
		if n, e := result.RowsAffected(); e != nil || n != 1 {
			return 0, errors.New("secret inventory changed during migration")
		}
	}
	if err = next.saveGeneration(ctx, tx); err != nil {
		return 0, err
	}
	payload, err := json.Marshal(map[string]any{"secrets": len(pending), "counts": counts})
	if err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, s.query("INSERT INTO audit_events(event_type,payload) VALUES($1,$2)"), event, string(payload)); err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	for _, f := range staged {
		if err = os.Rename(f.temp, f.path); err != nil {
			return len(pending), fmt.Errorf("the database was rotated, but the key file %s could not be replaced (the staged copy %s is used until it is): %w", f.path, f.temp, err)
		}
	}
	return len(pending), nil
}

// writeStagedFile writes a new file at path without following a symlink planted there: a stale entry is removed (a
// symlink is removed itself, not its target) and the file is created exclusively, which fails on any existing entry
// including a symlink (CR-10).
func writeStagedFile(path string, data []byte) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err = f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}
