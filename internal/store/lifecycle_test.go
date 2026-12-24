package store

import (
	"context"
	"crypto/rand"
	"nativesso/internal/domain"
	"nativesso/internal/pki"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReviewRotationPreservesSoftwareCA(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "rotation.db")
	old, next := make([]byte, 32), make([]byte, 32)
	rand.Read(old)
	rand.Read(next)
	s.SetEncryptionKey(old)
	admin, err := s.UserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateCA(ctx, admin.ID, CAParams{Name: "Test CA", Subject: pki.Subject{CN: "Test CA"}, ValidityDays: 365, PathLen: 1, Backend: "software"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.signerCA(ctx, id); err != nil {
		t.Fatal(err)
	}
	n, err := s.RotateEncryptionKey(ctx, next)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected a single migrated CA, got %d", n)
	}
	s.SetEncryptionKey(next)
	if _, _, err = s.signerCA(ctx, id); err != nil {
		t.Errorf("existing CA should load after key rotation: %v", err)
	}
}
func TestReviewDebugRetention(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "retention.db")
	if err := s.RecordSAMLDebug(ctx, domain.SAMLDebugMessage{Direction: "in", XML: "<Test/>"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, s.tq("UPDATE saml_debug_messages SET created_at=?"), time.Now().UTC().Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.RunDueScheduledTasks(ctx, "review", time.Minute); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSAMLDebug(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM saml_debug_messages").Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired diagnostic still stored: %d, %v", count, err)
	}
	if len(rows) != 0 {
		t.Errorf("expected zero messages after 25h with no new records, got %d", len(rows))
	}
}
func TestReviewKeyRetirement(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "retire.db")
	if _, _, err := s.SigningKey(ctx); err != nil {
		t.Fatal(err)
	}
	id, err := s.RotateSigningKey(ctx, "", "p256", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, s.tq("UPDATE oidc_signing_keys SET created_at=?"), time.Now().UTC().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, s.tq("UPDATE oidc_signing_keys SET created_at=? WHERE kid=?"), time.Now().UTC().Add(-25*time.Hour), id); err != nil {
		t.Fatal(err)
	}
	if err := s.RunDueScheduledTasks(ctx, "review", time.Minute); err != nil {
		t.Fatal(err)
	}
	keys, err := s.SigningPublicKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM oidc_signing_keys").Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected just one private key: %d, %v", count, err)
	}
	if len(keys) != 1 {
		t.Errorf("expected one published key after 25h with default tasks, got %d", len(keys))
	}
}

func TestMixedSecretMigrationAndRollback(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "migration.db")
	old, next := make([]byte, 32), make([]byte, 32)
	rand.Read(old)
	rand.Read(next)
	s.SetEncryptionKey(old)
	admin, err := s.UserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, "INSERT INTO smtp_settings(id,password) VALUES(1,'legacy-fixture')"); err != nil {
		t.Fatal(err)
	}
	if s.CheckEncryptionKey(ctx) == nil {
		t.Fatal("legacy state accepted before conversion")
	}
	if _, err = s.ProtectSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = s.BeginTOTPEnrollment(ctx, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RotateSigningKey(ctx, admin.ID, "p256", ""); err != nil {
		t.Fatal(err)
	}
	if err = s.StageSAMLKey(ctx, admin.ID, "p256", ""); err != nil {
		t.Fatal(err)
	}
	if err = s.CreateNotificationRule(ctx, admin.ID, "Rule", "test.*", "webhook", "https://example.com", "test-value", ""); err != nil {
		t.Fatal(err)
	}
	if err = s.Audit(ctx, admin.ID, "test.action", "", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if err = s.RequestPasswordReset(ctx, "admin", "https://sso.example", ""); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateRADIUSSource(ctx, admin.ID, domain.RADIUSSource{Name: "test", Server: "127.0.0.1:1812", Secret: "test-secret-value", TimeoutSecs: 5}, ""); err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateCA(ctx, admin.ID, CAParams{Name: "CA", Subject: pki.Subject{CN: "CA"}, ValidityDays: 365, PathLen: 1}, "")
	if err != nil {
		t.Fatal(err)
	}
	var raw string
	for _, column := range []string{"password FROM smtp_settings", "body FROM email_outbox", "secret FROM notification_rules", "secret FROM webhook_outbox", "private_key_pem FROM oidc_signing_keys", "private_key_pem FROM saml_idp_keys", "private_key_pem FROM saml_idp_staged", "shared_secret FROM radius_sources"} {
		if err = s.db.QueryRowContext(ctx, "SELECT "+column).Scan(&raw); err != nil || !strings.HasPrefix(raw, sealedPrefix) {
			t.Fatalf("%s not sealed: %v", column, err)
		}
	}
	// Damage one late record. Other secret classes must remain on the old key.
	var previous string
	if err = s.db.QueryRowContext(ctx, "SELECT key_data FROM pki_cas").Scan(&previous); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, "UPDATE pki_cas SET key_data='invalid'"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RotateEncryptionKey(ctx, next); err == nil {
		t.Fatal("damaged key accepted")
	}
	if settings, err := s.SMTPSettings(ctx); err != nil || settings.Password != "legacy-fixture" {
		t.Fatal("failed migration changed SMTP")
	}
	if _, err = s.db.ExecContext(ctx, s.query("UPDATE pki_cas SET key_data=$1"), previous); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RotateEncryptionKey(ctx, next); err != nil || n != 12 { // the webhook rule target and the queued delivery URL are sealed too
		t.Fatalf("mixed rotation: %d %v", n, err)
	}
	if s.CheckEncryptionKey(ctx) == nil {
		t.Fatal("stale generation still accepted")
	}
	s.SetEncryptionKey(next)
	if err = s.CheckEncryptionKey(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.signerCA(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err = s.GenerateCRL(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.SigningKey(ctx); err != nil {
		t.Fatal(err)
	}
	if err = s.ActivateSAMLKey(ctx, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SAMLIdentity(ctx); err != nil {
		t.Fatal(err)
	}
	if hook, e := s.ClaimDueWebhook(ctx, "test", time.Minute); e != nil || hook.Secret != "test-value" {
		t.Fatalf("webhook: %v", e)
	}
	msg, err := s.ClaimDueEmail(ctx, "test", time.Minute)
	if err != nil || !strings.Contains(msg.Body, "/login/reset?token=") {
		t.Fatalf("email: %v", err)
	}
	if err = s.FinishEmail(ctx, "test", msg.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRowContext(ctx, "SELECT body FROM email_outbox").Scan(&raw); err != nil || raw != "" {
		t.Fatal("sent reset body retained")
	}
}

func TestNoSecretFallback(t *testing.T) {
	s := openTestStore(t, "no-key.db")
	s.SetEncryptionKey(nil)
	if err := s.SaveSMTPSettings(context.Background(), "", domain.SMTPSettings{Host: "fixture", Password: "test"}, ""); err == nil {
		t.Fatal("saved SMTP credentials without a key")
	}
}

func TestServiceCredentialExpiryAndRotation(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "expiry.db")
	account, token, err := s.CreateServiceAccount(ctx, "", "machine", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if account.TokenExpiresAt == nil || time.Until(*account.TokenExpiresAt) < 89*24*time.Hour {
		t.Fatal("lifetime")
	}
	if _, _, err = s.ServiceAccountByToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListServiceAccounts(ctx)
	if err != nil || len(list) != 1 || list[0].LastUsedAt == nil {
		t.Fatal("missing token use", err)
	}
	if _, err = s.db.ExecContext(ctx, s.query("UPDATE service_token_lifetime SET expires_at=$1"), time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err = s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.ServiceAccountByToken(ctx, token); err == nil {
		t.Fatal("expired service token accepted after restart")
	}
	next, err := s.RotateServiceAccountToken(ctx, "", account.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.ServiceAccountByToken(ctx, token); err == nil {
		t.Fatal("old token accepted")
	}
	if _, _, err = s.ServiceAccountByToken(ctx, next); err != nil {
		t.Fatal(err)
	}
	if err = s.SetServiceAccountActive(ctx, "", account.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.ServiceAccountByToken(ctx, next); err == nil {
		t.Fatal("token accepted after disable")
	}
}

func TestRotationRollsBackOnAuditFailure(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "rollback.db")
	if err := s.CheckEncryptionKey(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateSigningKey(ctx, "", "p256", ""); err != nil {
		t.Fatal(err)
	}
	var before, after string
	if err := s.db.QueryRowContext(ctx, "SELECT private_key_pem FROM oidc_signing_keys").Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"CREATE UNIQUE INDEX fail_second_rotation ON audit_events(event_type) WHERE event_type='security.encryption_key_rotated'",
		"INSERT INTO audit_events(event_type,payload) VALUES('security.encryption_key_rotated','{}')",
	} {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	next := make([]byte, 32)
	rand.Read(next)
	if _, err := s.RotateEncryptionKey(ctx, next); err == nil {
		t.Fatal("audit failure ignored")
	}
	if err := s.db.QueryRowContext(ctx, "SELECT private_key_pem FROM oidc_signing_keys").Scan(&after); err != nil || after != before {
		t.Fatal("partial update", err)
	}
	if err := s.CheckEncryptionKey(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "DROP INDEX fail_second_rotation"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateEncryptionKey(ctx, next); err != nil {
		t.Fatal(err)
	}
}

func TestMaintenanceLockExclusion(t *testing.T) {
	ctx := context.Background()
	dialect, url := "postgres", os.Getenv("NATIVESSO_TEST_POSTGRES_URL")
	if url == "" {
		dialect = "sqlite"
		url = "file:" + t.TempDir() + "/lock.db"
	}
	first, err := Open(ctx, dialect, url)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(ctx, dialect, url)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err = first.LockMaintenance(ctx, url, false); err != nil {
		t.Fatal(err)
	}
	if second.LockMaintenance(ctx, url, true) == nil {
		t.Fatal("exclusive access while live")
	}
	first.Close()
	if err = second.LockMaintenance(ctx, url, true); err != nil {
		t.Fatal(err)
	}
}

func TestDeliveryReclaimedAfterWorkerLoss(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, "lease.db")
	id, err := s.EnqueueEmail(ctx, "local@example.com", "message", "sample")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ClaimDueEmail(ctx, "stopped", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ClaimDueEmail(ctx, "replacement", time.Minute); err == nil {
		t.Fatal("overlapping lease")
	}
	if _, err = s.db.ExecContext(ctx, s.query("UPDATE email_outbox SET lease_until=$1"), time.Now().UTC().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	item, err := s.ClaimDueEmail(ctx, "replacement", time.Minute)
	if err != nil || item.ID != id {
		t.Fatal("reclaim", err)
	}
	if s.FinishEmail(ctx, "stopped", id, nil) == nil {
		t.Fatal("stale completion")
	}
	if err = s.FinishEmail(ctx, "replacement", id, nil); err != nil {
		t.Fatal(err)
	}
	var body string
	if err = s.db.QueryRowContext(ctx, "SELECT body FROM email_outbox").Scan(&body); err != nil || body != "" {
		t.Fatal("sent content retained")
	}
}
