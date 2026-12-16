package store

import (
	signkeys "nativesso/internal/keys"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nativesso/internal/mfa"
)

func TestBackupVerifyAndRestoreSafety(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	database, err := Open(ctx, "sqlite", "file:"+filepath.Join(dir, "live.db"))
	if err != nil { t.Fatal(err) }
	defer database.Close()
	if err = database.Migrate(ctx); err != nil { t.Fatal(err) }
	if err = database.CreateInitialAdmin(ctx, "admin", "a@example.com", "Admin", "correct horse battery staple", ""); err != nil { t.Fatal(err) }

	dest := filepath.Join(dir, "backup.db")
	if err = database.BackupSQLite(ctx, dest); err != nil { t.Fatal(err) }
	if err = database.BackupSQLite(ctx, dest); err == nil { t.Fatal("overwrote an existing backup") }
	if st, _ := os.Stat(dest); st.Mode().Perm() != 0o600 { t.Errorf("backup mode %v, want 0600", st.Mode().Perm()) }
	info, err := VerifyBackup(ctx, dest)
	if err != nil || info.Users != 1 || info.SchemaVersion != CurrentSchemaVersion() || info.SchemaVersion < 27 { t.Fatalf("verify: %#v %v", info, err) }

	// the backup is a point-in-time copy: later changes are not in it
	if err = database.CreateUser(ctx, "", "late", "", "Late", "another long password", ""); err != nil { t.Fatal(err) }
	if info, _ = VerifyBackup(ctx, dest); info.Users != 1 { t.Errorf("backup changed after the fact: %d users", info.Users) }

	// corruption and impostors are caught
	data, _ := os.ReadFile(dest)
	broken := filepath.Join(dir, "broken.db")
	os.WriteFile(broken, append(bytes.Repeat([]byte{0}, 4096), data[4096:]...), 0o600)
	if _, err = VerifyBackup(ctx, broken); err == nil { t.Error("a corrupted backup verified") }
	notDB := filepath.Join(dir, "other.db")
	os.WriteFile(notDB, []byte("hello"), 0o600)
	if _, err = VerifyBackup(ctx, notDB); err == nil { t.Error("a text file verified") }
	if _, err = VerifyBackup(ctx, filepath.Join(dir, "missing.db")); err == nil { t.Error("a missing file verified") }

	// path parsing
	for in, want := range map[string]string{"file:/var/lib/n.db": "/var/lib/n.db", "file:/x/y.db?_pragma=busy_timeout(1)": "/x/y.db", "/plain/path.db": "/plain/path.db"} {
		if got, err := SQLitePath(in); err != nil || got != want { t.Errorf("SQLitePath(%q) = %q %v", in, got, err) }
	}
	if _, err = SQLitePath("file::memory:"); err == nil { t.Error("in-memory database accepted") }
}

func TestSigningKeyRotationKeepsOldKeysPublishedThenPrunes(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "rotate.db")
	oldKey, oldKID, err := database.SigningKey(ctx)
	if err != nil { t.Fatal(err) }
	keys, _ := database.SigningPublicKeys(ctx)
	if len(keys) != 1 || keys[0].KID != oldKID { t.Fatalf("initial keys: %v", keys) }

	newKID, err := database.RotateSigningKey(ctx, "", "", "")
	if err != nil || newKID == oldKID { t.Fatalf("rotate: %q %v", newKID, err) }
	signing, kid, _ := database.SigningKey(ctx)
	if kid != newKID || signkeys.Matches(signing, oldKey.Public()) { t.Fatal("signing did not move to the new key") }
	keys, _ = database.SigningPublicKeys(ctx)
	if len(keys) != 2 || keys[0].KID != newKID || keys[1].KID != oldKID { t.Fatalf("both keys must be published, newest first: %v", keys) }

	if n, _ := database.PruneRetiredSigningKeys(ctx); n != 0 { t.Error("the old key was pruned inside its grace period") }
	database.db.ExecContext(ctx, database.tq(`UPDATE oidc_signing_keys SET created_at=? WHERE kid=?`), time.Now().Add(-25*time.Hour).UTC(), newKID)
	database.db.ExecContext(ctx, database.tq(`UPDATE oidc_signing_keys SET created_at=? WHERE kid=?`), time.Now().Add(-48*time.Hour).UTC(), oldKID)
	if n, err := database.PruneRetiredSigningKeys(ctx); err != nil || n != 1 { t.Fatalf("prune: %d %v", n, err) }
	if keys, _ = database.SigningPublicKeys(ctx); len(keys) != 1 || keys[0].KID != newKID { t.Fatalf("after prune: %v", keys) }

	// the scheduled task rotates only when the newest key is old enough
	msg, err := database.runKeyRotation(ctx, 90)
	if err != nil || !bytesContains(msg, "days old") { t.Errorf("young key: %q %v", msg, err) }
	database.db.ExecContext(ctx, database.tq(`UPDATE oidc_signing_keys SET created_at=?`), time.Now().Add(-100*24*time.Hour).UTC())
	if msg, err = database.runKeyRotation(ctx, 90); err != nil || !bytesContains(msg, "rotated") { t.Errorf("old key: %q %v", msg, err) }
	if _, kid2, _ := database.SigningKey(ctx); kid2 == newKID { t.Error("the task did not rotate an old key") }
}

func bytesContains(s, sub string) bool { return bytes.Contains([]byte(s), []byte(sub)) }

func TestEncryptionKeyRotationReencryptsMFASecrets(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "enckey.db")
	oldKey, newKey := make([]byte, 32), make([]byte, 32)
	rand.Read(oldKey); rand.Read(newKey)
	database.SetEncryptionKey(oldKey)
	admin, _ := database.UserByUsername(ctx, "admin")
	secretText, err := database.BeginTOTPEnrollment(ctx, admin.ID, "")
	if err != nil { t.Fatal(err) }
	// activate to also have an enabled (non-pending) secret
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretText)
	if err != nil { t.Fatal(err) }
	code := mfa.Code(secret, time.Now().UTC())
	if _, err = database.ActivateTOTP(ctx, admin.ID, code, ""); err != nil { t.Fatal(err) }
	if _, err = database.BeginTOTPEnrollment(ctx, admin.ID, ""); err != nil { t.Fatal(err) } // leaves a pending secret too

	if _, err = database.RotateEncryptionKey(ctx, newKey[:16]); err == nil { t.Fatal("accepted a short key") }
	n, err := database.RotateEncryptionKey(ctx, newKey)
	if err != nil || n != 2 { t.Fatalf("rotated %d secrets: %v", n, err) }

	// with the old key the data no longer decrypts; with the new key it does
	var ct, nonce []byte
	database.db.QueryRowContext(ctx, database.tq(`SELECT totp_ciphertext,totp_nonce FROM user_mfa WHERE user_id=?`), admin.ID).Scan(&ct, &nonce)
	if _, err = database.decryptMFASecret(admin.ID, ct, nonce); err == nil { t.Error("the old key still decrypts after rotation") }
	database.SetEncryptionKey(newKey)
	got, err := database.decryptMFASecret(admin.ID, ct, nonce)
	if err != nil || !bytes.Equal(got, secret) { t.Fatalf("secret changed or unreadable under the new key: %v", err) }

	// rotating with the wrong current key fails and changes nothing
	other := make([]byte, 32)
	rand.Read(other)
	database.SetEncryptionKey(other)
	if _, err = database.RotateEncryptionKey(ctx, oldKey); err == nil { t.Fatal("rotation with the wrong current key succeeded") }
	database.SetEncryptionKey(newKey)
	if _, err = database.decryptMFASecret(admin.ID, ct, nonce); err != nil { t.Error("a failed rotation modified the data") }
}
