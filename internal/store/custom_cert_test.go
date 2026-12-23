package store

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"nativesso/internal/keys"
	"nativesso/internal/saml"
)

func testPair(t *testing.T, notAfter time.Time) (certPEM, keyPEM string, key *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "custom.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})), key
}

func TestParseCustomKeyPair(t *testing.T) {
	certPEM, keyPEM, key := testPair(t, time.Now().AddDate(1, 0, 0))
	if _, err := ParseCustomKeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("valid pair rejected: %v", err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	if _, err := ParseCustomKeyPair(certPEM, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))); err != nil {
		t.Fatalf("PKCS#8 rejected: %v", err)
	}
	_, otherKey, _ := testPair(t, time.Now().AddDate(1, 0, 0))
	if _, err := ParseCustomKeyPair(certPEM, otherKey); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched key accepted: %v", err)
	}
	expired, expiredKey, _ := testPair(t, time.Now().Add(-time.Minute))
	if _, err := ParseCustomKeyPair(expired, expiredKey); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired accepted: %v", err)
	}
	if _, err := ParseCustomKeyPair("junk", keyPEM); err == nil {
		t.Fatal("junk certificate accepted")
	}
	if _, err := ParseCustomPrivateKey("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"); err == nil {
		t.Fatal("encrypted key accepted")
	}
}

func TestStageCustomKeyAndActivate(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "custom.db")
	certPEM, keyPEM, _ := testPair(t, time.Now().AddDate(1, 0, 0))
	if err := database.StageSAMLCustomKey(ctx, "", certPEM, keyPEM, "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if staged, _ := database.SAMLKeyStatus(ctx); !staged {
		t.Fatal("not staged")
	}
	if err := database.ActivateSAMLKey(ctx, "", "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	id, err := database.SAMLIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if subjectOf(id.CertDER) != "CN=custom.example" {
		t.Fatalf("active certificate is %q", subjectOf(id.CertDER))
	}
	if err := database.StageSAMLCustomKey(ctx, "", certPEM, "bad", "127.0.0.1:1"); err == nil {
		t.Fatal("bad key staged")
	}
}

func TestImportSigningKeyBecomesNewest(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "oidckey.db")
	_, keyPEM, key := testPair(t, time.Now().AddDate(1, 0, 0))
	kid, err := database.ImportSigningKey(ctx, "", keyPEM, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	got, gotKID, err := database.SigningKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if gotKID != kid || !keys.Matches(got, key.Public()) {
		t.Fatal("imported key is not the signing key")
	}
}

func TestAuditStoresRequestHeaders(t *testing.T) {
	ctx := WithRequestMeta(context.Background(), map[string]string{"user_agent": "UA/1", "client_cert_fingerprint": "AB:CD"})
	database := openTestStore(t, "auditmeta.db")
	if err := database.Audit(ctx, "", "test.event", "192.0.2.1:1", map[string]any{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	var payload string
	if err := database.db.QueryRowContext(context.Background(), `SELECT payload FROM audit_events WHERE event_type='test.event'`).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var fields struct {
		K       string            `json:"k"`
		Request map[string]string `json:"request"`
	}
	if err := json.Unmarshal([]byte(payload), &fields); err != nil {
		t.Fatal(err)
	}
	if fields.K != "v" || fields.Request["user_agent"] != "UA/1" || fields.Request["client_cert_fingerprint"] != "AB:CD" {
		t.Error("audit event missing expected key or request metadata")
	}
}

func pairOf(t *testing.T, kind string) (certPEM, keyPEM string, key crypto.Signer) {
	t.Helper()
	key, err := keys.Generate(kind)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "custom." + kind}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err = keys.MarshalPrivate(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), keyPEM, key
}

func TestCustomKeysOfEveryTypeBecomeActive(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"rsa", "p256", "p384", "p521", "ed25519"} {
		t.Run(kind, func(t *testing.T) {
			database := openTestStore(t, "kinds-"+kind+".db")
			certPEM, keyPEM, key := pairOf(t, kind)

			// SAML: stage, activate, read back the identity that signs
			if err := database.StageSAMLCustomKey(ctx, "", certPEM, keyPEM, "127.0.0.1:1"); err != nil {
				t.Fatal(err)
			}
			if err := database.ActivateSAMLKey(ctx, "", "127.0.0.1:1"); err != nil {
				t.Fatal(err)
			}
			id, err := database.SAMLIdentity(ctx)
			if err != nil || !keys.Matches(id.Key, key.Public()) {
				t.Fatalf("active SAML key is not the imported one: %v", err)
			}
			if _, err = id.SignedResponse(saml.Assertion{Issuer: "i", Audience: "a", Recipient: "https://sp/acs", NameID: "n", NameIDFormat: saml.NameIDEmail, AuthnInstant: time.Now()}, time.Now()); err != nil {
				t.Fatalf("cannot sign with the imported key: %v", err)
			}

			// OIDC: import becomes the signing key and is published
			kid, err := database.ImportSigningKey(ctx, "", keyPEM, "127.0.0.1:1")
			if err != nil {
				t.Fatal(err)
			}
			got, gotKID, err := database.SigningKey(ctx)
			if err != nil || gotKID != kid || !keys.Matches(got, key.Public()) {
				t.Fatalf("OIDC signing key: %v", err)
			}
			published, err := database.SigningPublicKeys(ctx)
			if err != nil || published[0].KID != kid {
				t.Fatalf("published keys: %v", err)
			}
			// rotation keeps the type the operator chose
			newKID, err := database.RotateSigningKey(ctx, "", "", "task")
			if err != nil {
				t.Fatal(err)
			}
			rotated, rotatedKID, _ := database.SigningKey(ctx)
			if rotatedKID != newKID || keys.Describe(rotated.Public()) != keys.Describe(key.Public()) {
				t.Errorf("rotation changed the key type from %s to %s", keys.Describe(key.Public()), keys.Describe(rotated.Public()))
			}
			if keys.Matches(rotated, key.Public()) {
				t.Error("rotation reused the old key")
			}
		})
	}
}

func TestSAMLProviderCertificateTypes(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "spcerts.db")
	if err := database.CreateSAMLServiceProvider(ctx, "", "https://sp.example", "SP", "https://sp.example/acs", "email", ""); err != nil {
		t.Fatal(err)
	}
	sps, _ := database.ListSAMLServiceProviders(ctx)
	for _, kind := range []string{"rsa", "p256", "p384", "p521", "ed25519"} {
		certPEM, _, _ := pairOf(t, kind)
		if err := database.SetSAMLServiceProviderSecurity(ctx, "", sps[0].ID, "", certPEM, ""); err != nil {
			t.Errorf("%s certificate refused: %v", kind, err)
		}
	}
	// a P-224 certificate is not supported
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "p224"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &p224.PublicKey, p224)
	if err != nil {
		t.Skipf("cannot build a P-224 certificate here: %v", err)
	}
	if err = database.SetSAMLServiceProviderSecurity(ctx, "", sps[0].ID, "", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), ""); err == nil {
		t.Error("P-224 certificate accepted")
	}
}

func TestCustomKeyPairValidationAcrossTypes(t *testing.T) {
	certPEM, _, _ := pairOf(t, "p384")
	_, otherKey, _ := pairOf(t, "p384")
	if _, err := ParseCustomKeyPair(certPEM, otherKey); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("mismatched EC key: %v", err)
	}
	_, edKey, _ := pairOf(t, "ed25519")
	if _, err := ParseCustomKeyPair(certPEM, edKey); err == nil {
		t.Error("Ed25519 key accepted for a P-384 certificate")
	}
	edCert, edKey2, _ := pairOf(t, "ed25519")
	if _, err := ParseCustomKeyPair(edCert, edKey2); err != nil {
		t.Errorf("valid Ed25519 pair: %v", err)
	}
}

func TestGeneratedKeysOfEveryKind(t *testing.T) {
	ctx := context.Background()
	want := map[string]string{"rsa": "RSA 2048", "p256": "ECDSA P-256", "p384": "ECDSA P-384", "p521": "ECDSA P-521", "ed25519": "Ed25519", "": "RSA 2048"}
	for kind, described := range want {
		t.Run("saml-"+kind, func(t *testing.T) {
			database := openTestStore(t, "gen-saml-"+kind+".db")
			if err := database.StageSAMLKey(ctx, "", kind, "127.0.0.1:1"); err != nil {
				t.Fatal(err)
			}
			if err := database.ActivateSAMLKey(ctx, "", "127.0.0.1:1"); err != nil {
				t.Fatal(err)
			}
			id, err := database.SAMLIdentity(ctx)
			if err != nil || keys.Describe(id.Key.Public()) != described {
				t.Fatalf("active key %v (%v), want %s", keys.Describe(id.Key.Public()), err, described)
			}
			cert, _ := x509.ParseCertificate(id.CertDER)
			if keys.Describe(cert.PublicKey) != described {
				t.Errorf("certificate key %s", keys.Describe(cert.PublicKey))
			}
			if _, err = id.SignedResponse(saml.Assertion{Issuer: "i", Audience: "a", Recipient: "https://sp/acs", NameID: "n", NameIDFormat: saml.NameIDEmail, AuthnInstant: time.Now()}, time.Now()); err != nil {
				t.Fatal(err)
			}
		})
		t.Run("oidc-"+kind, func(t *testing.T) {
			database := openTestStore(t, "gen-oidc-"+kind+".db")
			kid, err := database.RotateSigningKey(ctx, "", kind, "127.0.0.1:1")
			if err != nil {
				t.Fatal(err)
			}
			key, gotKID, err := database.SigningKey(ctx)
			if err != nil || gotKID != kid || keys.Describe(key.Public()) != described {
				t.Fatalf("signing key %s (%v), want %s", keys.Describe(key.Public()), err, described)
			}
		})
	}
	database := openTestStore(t, "gen-bad.db")
	if err := database.StageSAMLKey(ctx, "", "dsa", ""); err == nil {
		t.Error("unknown SAML key kind accepted")
	}
	if _, err := database.RotateSigningKey(ctx, "", "dsa", ""); err == nil {
		t.Error("unknown OIDC key kind accepted")
	}
	if staged, _ := database.SAMLKeyStatus(ctx); staged {
		t.Error("a failed generation left a staged key")
	}
}

func TestDiscoverablePasskeyChallenges(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "discoverable.db")
	c, err := database.CreateDiscoverablePasskeyChallenge(ctx, "/admin/users", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	next, err := database.ConsumeDiscoverablePasskeyChallenge(ctx, c)
	if err != nil || next != "/admin/users" {
		t.Fatalf("consume: %q %v", next, err)
	}
	if _, err = database.ConsumeDiscoverablePasskeyChallenge(ctx, c); err == nil {
		t.Error("a challenge worked twice")
	}
	if _, err = database.ConsumeDiscoverablePasskeyChallenge(ctx, "unknown"); err == nil {
		t.Error("unknown challenge accepted")
	}
	expired, _ := database.CreateDiscoverablePasskeyChallenge(ctx, "", -time.Minute)
	if _, err = database.ConsumeDiscoverablePasskeyChallenge(ctx, expired); err == nil {
		t.Error("expired challenge accepted")
	}
	// a user-bound challenge is not a discoverable one, and the reverse
	if _, err = database.PasskeyUserByID(ctx, "missing"); err == nil {
		t.Error("unknown user returned")
	}
	// the number of pending challenges is capped
	for i := 0; i < maxDiscoverableChallenges; i++ {
		if _, err = database.db.ExecContext(ctx, database.query(`INSERT INTO passkey_discoverable_challenges(challenge_hash,next_path,expires_at) VALUES($1,'',$2)`), []byte(fmt.Sprintf("h%08d", i)), time.Now().Add(time.Hour).UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = database.CreateDiscoverablePasskeyChallenge(ctx, "", time.Minute); err == nil {
		t.Error("the cap was not enforced")
	}
}

func TestDeleteServiceAccount(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "delsa.db")
	admin, _ := database.UserByUsername(ctx, "admin")
	roleID := func(name string) string {
		roles, _ := database.ListRoles(ctx)
		for _, r := range roles {
			if r.Name == name {
				return r.ID
			}
		}
		return ""
	}
	// a role made for one key goes with the key; a shared role stays
	if err := database.CreateRole(ctx, admin.ID, "API key: solo", "", []string{"users.read"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateRole(ctx, admin.ID, "Readers", "", []string{"users.read"}, ""); err != nil {
		t.Fatal(err)
	}
	solo, soloToken, err := database.CreateServiceAccount(ctx, admin.ID, "solo", roleID("API key: solo"), "")
	if err != nil {
		t.Fatal(err)
	}
	shared, _, err := database.CreateServiceAccount(ctx, admin.ID, "shared", roleID("Readers"), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.ServiceAccountByToken(ctx, soloToken); err != nil {
		t.Fatal(err)
	}

	if err = database.DeleteServiceAccount(ctx, admin.ID, solo.ID, "127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = database.ServiceAccountByToken(ctx, soloToken); err == nil {
		t.Error("a deleted account's token still works")
	}
	if roleID("API key: solo") != "" {
		t.Error("the key's own role was left behind")
	}
	if roleID("Readers") == "" {
		t.Error("a shared role was deleted")
	}
	if err = database.DeleteServiceAccount(ctx, admin.ID, solo.ID, ""); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("deleting twice: %v", err)
	}

	// a role that another account also holds is not removed even if named like a key role
	if err = database.CreateRole(ctx, admin.ID, "API key: both", "", []string{"users.read"}, ""); err != nil {
		t.Fatal(err)
	}
	a, _, _ := database.CreateServiceAccount(ctx, admin.ID, "a", roleID("API key: both"), "")
	b, _, _ := database.CreateServiceAccount(ctx, admin.ID, "b", roleID("API key: both"), "")
	if err = database.DeleteServiceAccount(ctx, admin.ID, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	if roleID("API key: both") == "" {
		t.Error("a role still held by another account was deleted")
	}
	// the last service account can be deleted: having none is a valid state
	for _, id := range []string{b.ID, shared.ID} {
		if err = database.DeleteServiceAccount(ctx, admin.ID, id, ""); err != nil {
			t.Fatal(err)
		}
	}
	if accounts, _ := database.ListServiceAccounts(ctx); len(accounts) != 0 {
		t.Errorf("%d accounts left", len(accounts))
	}
}
