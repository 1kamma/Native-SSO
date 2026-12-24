package store

import (
	"context"
	"encoding/pem"
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/saml"
)

// S-11: the identity provider's email counts as verified only when the source is marked as authoritative for it.
func TestSAMLEmailIsVerifiedOnlyForATrustedSource(t *testing.T) {
	result := saml.Result{NameID: "u1", Attributes: map[string][]string{"email": {"alice@example.com"}}}
	untrusted, _ := samlClaims(domain.SAMLSource{EmailAttr: "email"}, result)
	if untrusted.Email != "alice@example.com" || untrusted.EmailVerified {
		t.Errorf("an untrusted source's email was treated as verified: %+v", untrusted)
	}
	trusted, _ := samlClaims(domain.SAMLSource{EmailAttr: "email", EmailTrusted: true}, result)
	if !trusted.EmailVerified {
		t.Errorf("a trusted source's email was not verified: %+v", trusted)
	}
	if none, _ := samlClaims(domain.SAMLSource{EmailAttr: "email", EmailTrusted: true}, saml.Result{NameID: "u2"}); none.EmailVerified {
		t.Error("no email can never be verified")
	}
}

func TestSAMLSourceEmailTrustSettingRules(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "saml-email-trust")
	admin, _ := database.UserByUsername(ctx, "admin")
	identity, err := saml.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.CertDER}))
	base := domain.SAMLSource{IdPEntityID: "e", SSOURL: "https://idp.example.com/sso", IdPCertPEM: cert, AllowedDomains: "example.com"}

	// automatic creation checks the domain, so it cannot be combined with an untrusted email
	bad := base
	bad.Name, bad.AllowCreate = "creates", true
	if err := database.CreateSAMLSource(ctx, admin.ID, bad, ""); err == nil {
		t.Fatal("automatic creation was allowed for a source whose email is not trusted")
	}
	plain := base
	plain.Name = "plain"
	if err := database.CreateSAMLSource(ctx, admin.ID, plain, ""); err != nil {
		t.Fatal(err)
	}
	trusting := base
	trusting.Name, trusting.AllowCreate, trusting.EmailTrusted = "trusting", true, true
	if err := database.CreateSAMLSource(ctx, admin.ID, trusting, ""); err != nil {
		t.Fatal(err)
	}
	sources, _ := database.ListSAMLSources(ctx, false)
	byName := map[string]domain.SAMLSource{}
	for _, s := range sources {
		byName[s.Name] = s
	}
	if byName["plain"].EmailTrusted || !byName["trusting"].EmailTrusted {
		t.Fatalf("defaults: %+v", byName)
	}
	// trust can be granted and withdrawn, but not withdrawn while accounts are created from it
	if err := database.SetSAMLSourceEmailTrusted(ctx, admin.ID, byName["plain"].ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := database.SAMLSource(ctx, byName["plain"].ID); !got.EmailTrusted {
		t.Error("trust was not stored")
	}
	if err := database.SetSAMLSourceEmailTrusted(ctx, admin.ID, byName["trusting"].ID, false, ""); err == nil {
		t.Error("trust was withdrawn from a source that creates accounts")
	}
}

// Sources that existed before the setting keep trusting the provider's email (the backfill in schema 60).
func TestExistingSAMLSourcesKeepTrustingEmail(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "saml-email-backfill")
	identity, _ := saml.NewIdentity()
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.CertDER}))
	// a source created by an older release: a row in saml_sources and none in saml_source_options
	if _, err := database.db.ExecContext(ctx, database.query(`INSERT INTO saml_sources(id,name,idp_entity_id,sso_url,idp_cert_pem) VALUES('old','Old','e','https://idp.example.com/sso',$1)`), cert); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `DELETE FROM nativesso_schema WHERE version=60`); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := database.SAMLSource(ctx, "old"); err != nil || !got.EmailTrusted {
		t.Errorf("an existing source lost email trust on upgrade: %+v %v", got, err)
	}
	// ... while a source added after the upgrade is not trusted by default, and a second start changes nothing
	if _, err := database.db.ExecContext(ctx, database.query(`INSERT INTO saml_sources(id,name,idp_entity_id,sso_url,idp_cert_pem) VALUES('new','New','e2','https://idp.example.com/sso',$1)`), cert); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := database.SAMLSource(ctx, "new"); got.EmailTrusted {
		t.Error("a source created after the upgrade was trusted by the backfill")
	}
}
