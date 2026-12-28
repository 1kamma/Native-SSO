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

// RG-8: a source trusted for email but not for verification lets the address pass the domain check, yet the account's
// address is not recorded as verified (so tokens send email_verified=false). With the flag on it is.
func TestSAMLJITVerifiesTheAddressOnlyForAVerifiedTrustedSource(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "saml-verified-trust")
	admin, _ := database.UserByUsername(ctx, "admin")
	identity, _ := saml.NewIdentity()
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.CertDER}))
	base := domain.SAMLSource{IdPEntityID: "e", SSOURL: "https://idp.example.com/sso", IdPCertPEM: cert, AllowedDomains: "example.com", AllowCreate: true, EmailTrusted: true}
	for _, name := range []string{"plain", "verifying"} {
		src := base
		src.Name, src.EmailVerifiedTrusted = name, name == "verifying"
		if err := database.CreateSAMLSource(ctx, admin.ID, src, ""); err != nil {
			t.Fatal(err)
		}
	}
	sources, _ := database.ListSAMLSources(ctx, false)
	byName := map[string]domain.SAMLSource{}
	for _, s := range sources {
		byName[s.Name] = s
	}
	if byName["plain"].EmailVerifiedTrusted || !byName["verifying"].EmailVerifiedTrusted {
		t.Fatalf("flag defaults: %+v", byName)
	}
	verified := func(email string) bool {
		users, _ := database.ListUsers(ctx)
		for _, u := range users {
			if u.Email == email {
				return u.EmailVerified
			}
		}
		t.Fatalf("no user with %s", email)
		return false
	}
	for name, email := range map[string]string{"plain": "a@example.com", "verifying": "b@example.com"} {
		res := saml.Result{NameID: "id-" + name, Attributes: map[string][]string{"email": {email}, "uid": {name}}}
		if _, err := database.SAMLSourceSignIn(ctx, byName[name], res, ""); err != nil {
			t.Fatal(err)
		}
	}
	if verified("a@example.com") {
		t.Error("a source trusted only for email recorded the address as verified")
	}
	if !verified("b@example.com") {
		t.Error("a verified-trusted source did not record the address")
	}
	// the admin list counts accounts holding a verified address through each source
	sources, _ = database.ListSAMLSources(ctx, false)
	for _, s := range sources {
		want := 0
		if s.Name == "verifying" {
			want = 1
		}
		if s.VerifiedAccounts != want {
			t.Errorf("%s: verified accounts %d, want %d", s.Name, s.VerifiedAccounts, want)
		}
	}
}

func TestSAMLVerifiedTrustNeedsEmailTrustAndIsAudited(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "saml-verified-trust-rules")
	admin, _ := database.UserByUsername(ctx, "admin")
	identity, _ := saml.NewIdentity()
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.CertDER}))
	base := domain.SAMLSource{IdPEntityID: "e", SSOURL: "https://idp.example.com/sso", IdPCertPEM: cert}
	bad := base
	bad.Name, bad.EmailVerifiedTrusted = "bad", true
	if err := database.CreateSAMLSource(ctx, admin.ID, bad, ""); err == nil {
		t.Fatal("created with the verified flag but without email trust")
	}
	ok := base
	ok.Name = "ok"
	if err := database.CreateSAMLSource(ctx, admin.ID, ok, ""); err != nil {
		t.Fatal(err)
	}
	sources, _ := database.ListSAMLSources(ctx, false)
	id := sources[0].ID
	if err := database.SetSAMLSourceEmailVerifiedTrusted(ctx, admin.ID, id, true, ""); err == nil {
		t.Fatal("the flag was set without email trust")
	}
	if err := database.SetSAMLSourceEmailTrusted(ctx, admin.ID, id, true, ""); err != nil {
		t.Fatal(err)
	}
	if err := database.SetSAMLSourceEmailVerifiedTrusted(ctx, admin.ID, id, true, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := database.SAMLSource(ctx, id); !got.EmailVerifiedTrusted {
		t.Fatal("flag not stored")
	}
	var n int
	if err := database.db.QueryRowContext(ctx, database.query(`SELECT COUNT(*) FROM audit_events WHERE event_type='saml_source.email_verified_trust_changed'`)).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit rows %d %v", n, err)
	}
	// withdrawing email trust withdraws the opt-in too
	if err := database.SetSAMLSourceEmailTrusted(ctx, admin.ID, id, false, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := database.SAMLSource(ctx, id); got.EmailVerifiedTrusted || got.EmailTrusted {
		t.Errorf("flags after withdrawing trust: %+v", got)
	}
}

// RG-8: sources that existed before the flag (and the backfilled email trust of schema 60) are not verified-trusted.
func TestExistingSAMLSourcesAreNotVerifiedTrusted(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "saml-verified-backfill")
	identity, _ := saml.NewIdentity()
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.CertDER}))
	if _, err := database.db.ExecContext(ctx, database.query(`INSERT INTO saml_sources(id,name,idp_entity_id,sso_url,idp_cert_pem) VALUES('old','Old','e','https://idp.example.com/sso',$1)`), cert); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `DELETE FROM nativesso_schema WHERE version IN (60,73)`); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := database.SAMLSource(ctx, "old"); !got.EmailTrusted || got.EmailVerifiedTrusted {
		t.Errorf("after upgrade: %+v", got)
	}
}
