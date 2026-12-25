package store

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
)

// CR-12: plaintext webhook URLs and queued email bodies are sealed by the startup step.
func TestSealLegacyPlaintext(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "legacy-seal.db")
	key := make([]byte, 32)
	rand.Read(key)
	database.SetEncryptionKey(key)
	if _, err := database.db.ExecContext(ctx, database.tq(`INSERT INTO email_outbox(id,to_address,subject,body) VALUES('e1','a@example.com','s','reset link https://x/y')`)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, database.tq(`INSERT INTO webhook_outbox(id,url,body,secret) VALUES('w1','https://hooks.example.com/T/secret','{}','')`)); err != nil {
		t.Fatal(err)
	}
	n, err := database.SealLegacyPlaintext(ctx)
	if err != nil || n != 2 {
		t.Fatalf("sealed %d, err %v", n, err)
	}
	var body, url string
	database.db.QueryRowContext(ctx, `SELECT body FROM email_outbox WHERE id='e1'`).Scan(&body)
	database.db.QueryRowContext(ctx, `SELECT url FROM webhook_outbox WHERE id='w1'`).Scan(&url)
	if !strings.HasPrefix(body, "sealed:v") || !strings.HasPrefix(url, "sealed:v") {
		t.Errorf("still plain: %q %q", body, url)
	}
	if plain, err := database.openSecret("Webhook delivery url:w1", url); err != nil || plain != "https://hooks.example.com/T/secret" {
		t.Errorf("round trip: %q %v", plain, err)
	}
	if n, _ = database.SealLegacyPlaintext(ctx); n != 0 {
		t.Errorf("second run sealed %d", n)
	}
}
