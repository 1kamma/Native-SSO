package store

import (
	"context"
	"testing"
	"time"
)

// CR-3: after a compromise the old OIDC keys and retired SAML certificates stop being published at once.
func TestPurgeRetiredSigningKeys(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "purge.db")
	if _, _, err := database.SigningKey(ctx); err != nil {
		t.Fatal(err)
	}
	newKID, err := database.RotateSigningKey(ctx, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.db.ExecContext(ctx, database.tq(`INSERT INTO saml_idp_retired(certificate_pem,retired_at) VALUES('x',?)`), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if keys, _ := database.SigningPublicKeys(ctx); len(keys) != 2 {
		t.Fatalf("before purge: %d keys", len(keys))
	}
	oidc, saml, err := database.PurgeRetiredSigningKeys(ctx, "", "")
	if err != nil || oidc != 1 || saml != 1 {
		t.Fatalf("purge: %d %d %v", oidc, saml, err)
	}
	keys, _ := database.SigningPublicKeys(ctx)
	if len(keys) != 1 || keys[0].KID != newKID {
		t.Errorf("after purge: %v", keys)
	}
}
