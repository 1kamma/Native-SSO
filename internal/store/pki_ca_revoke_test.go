package store

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"path/filepath"
	"testing"

	"nativesso/internal/pki"
)

// CR-2: a subordinate CA can be revoked; the parent's CRL lists it and nothing below it issues again.
func TestRevokeSubordinateCA(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "carevoke.db")
	key := make([]byte, 32)
	rand.Read(key)
	database.SetEncryptionKey(key)
	database.SetPublicBaseURL("https://sso.example.com")
	admin, _ := database.UserByUsername(ctx, "admin")
	rootID, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Root", Subject: pki.Subject{CN: "Root"}, ValidityDays: 3650, PathLen: 2, Backend: "file", KeyPath: filepath.Join(t.TempDir(), "root.key")}, "")
	if err != nil {
		t.Fatal(err)
	}
	midID, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Mid", ParentID: rootID, Subject: pki.Subject{CN: "Mid"}, ValidityDays: 1825, PathLen: 1}, "")
	if err != nil {
		t.Fatal(err)
	}
	leafCAID, err := database.CreateCA(ctx, admin.ID, CAParams{Name: "Leaf", ParentID: midID, Subject: pki.Subject{CN: "Leaf"}, ValidityDays: 365, PathLen: 0}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = database.RevokeCA(ctx, admin.ID, rootID, "caCompromise", ""); err == nil {
		t.Error("a root CA was revoked")
	}
	if err = database.RevokeCA(ctx, admin.ID, midID, "bogus", ""); err == nil {
		t.Error("an unknown reason was accepted")
	}
	if err = database.SetCAStatus(ctx, admin.ID, midID, "revoked:caCompromise", ""); err != nil {
		t.Fatal(err)
	}
	if err = database.RevokeCA(ctx, admin.ID, midID, "caCompromise", ""); err == nil {
		t.Error("revoked twice")
	}
	der, err := database.GenerateCRL(ctx, rootID)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	midPEM, _ := database.CACertPEM(ctx, midID)
	midCert, _ := pki.ParseCertPEM(midPEM)
	found := false
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(midCert.SerialNumber) == 0 {
			found = true
		}
	}
	if !found {
		t.Error("the revoked CA is not on its issuer's CRL")
	}
	if err = database.SetCAStatus(ctx, admin.ID, midID, "active", ""); err == nil {
		t.Error("a revoked CA was reactivated")
	}
	if err = database.SetCAStatus(ctx, admin.ID, leafCAID, "active", ""); err == nil {
		t.Error("a CA below a revoked CA was reactivated")
	}
	if revoked, err := database.caChainRevoked(ctx, leafCAID); err != nil || !revoked {
		t.Errorf("the chain below a revoked CA is not marked revoked: %v %v", revoked, err)
	}
	if revoked, _ := database.caChainRevoked(ctx, rootID); revoked {
		t.Error("the root was marked revoked")
	}
}
