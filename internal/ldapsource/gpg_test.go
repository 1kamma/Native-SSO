package ldapsource

import (
	"strings"
	"testing"

	"nativesso/internal/domain"
	"nativesso/internal/pgp"
	"nativesso/internal/testldap"
)

const gpgAdminDN = "cn=admin,dc=example,dc=com"

func gpgDirectory(t *testing.T) (*testldap.Server, GPGLDAP) {
	t.Helper()
	server, ca := testldap.StartTLSDirectory(t)
	server.Add(gpgAdminDN, map[string][]string{"userPassword": {"temp-secret"}}, true)
	server.Add("", map[string][]string{"objectClass": {"top"}, "subschemaSubentry": {"cn=subschema"}}, false)
	server.Add("cn=subschema", map[string][]string{"objectClass": {"subschema"}, "attributeTypes": {"( 2.5.4.3 NAME 'cn' )"}, "objectClasses": {"( 2.5.6.0 NAME 'top' )"}}, true)
	server.Add("cn=config", map[string][]string{}, true)
	return server, GPGLDAP{CAPEM: ca, URL: server.URL, BindDN: gpgAdminDN, Password: "temp-secret"}
}

func gpgKey(t *testing.T, name, email string) domain.GPGKey {
	t.Helper()
	g, err := pgp.Generate(pgp.GenerateParams{Algorithm: "nistp256", Name: name, Emails: []string{email}})
	if err != nil {
		t.Fatal(err)
	}
	return domain.GPGKey{Fingerprint: g.Info.Fingerprint, KeyID: g.Info.KeyID, Algo: g.Info.Algo, Bits: g.Info.Bits, UIDs: g.Info.UIDs, Armor: g.Info.Armor}
}

func TestGPGSchemaDefinitionsAreWellFormed(t *testing.T) {
	attrs, classes, err := GPGSchemaDefinitions("")
	if err != nil || len(attrs) != 6 || len(classes) != 2 {
		t.Fatalf("%v %d %d", err, len(attrs), len(classes))
	}
	for _, d := range append(attrs, classes...) {
		if strings.Count(d, "(") != strings.Count(d, ")") || !strings.HasPrefix(d, "( "+DefaultGPGOIDBase+".") {
			t.Errorf("malformed: %s", d)
		}
	}
	for _, bad := range []string{"1.2", "abc", "1.3.6.1.4.1.1; drop", "1.3.6.1.4.1.1."} {
		if _, _, err := GPGSchemaDefinitions(bad); err == nil {
			t.Errorf("OID base %q accepted", bad)
		}
	}
}

func TestGPGTemporaryCredentialsAreChecked(t *testing.T) {
	_, conn := gpgDirectory(t)
	conn.Password = "wrong"
	if _, err := TestGPGConnection(conn); err == nil || !strings.Contains(err.Error(), "bind") {
		t.Errorf("wrong password: %v", err)
	}
	conn.URL = "http://example.org"
	if _, err := TestGPGConnection(conn); err == nil {
		t.Error("a non-LDAP address was accepted")
	}
}

func TestGPGInstallSchemaAndPublish(t *testing.T) {
	server, conn := gpgDirectory(t)
	state, err := TestGPGConnection(conn)
	if err != nil || state.Complete || len(state.Missing) != 8 {
		t.Fatalf("fresh directory: %+v %v", state, err)
	}
	key := gpgKey(t, "Ada Lovelace", "ada@example.org")

	if _, err = PublishGPGKeys(conn, GPGPublish{ContainerDN: "ou=pgp,dc=example,dc=com"}, []domain.GPGKey{key}); err == nil || !strings.Contains(err.Error(), "schema is not installed") {
		t.Fatalf("publishing without schema: %v", err)
	}
	if _, err = InstallGPGSchema(conn, "bogus"); err == nil {
		t.Error("unknown style accepted")
	}
	if msg, err := InstallGPGSchema(conn, "subschema"); err != nil || !strings.Contains(msg, "Installed 6 attribute types and 2 object classes") {
		t.Fatalf("install: %q %v", msg, err)
	}
	if state, err = TestGPGConnection(conn); err != nil || !state.Complete {
		t.Fatalf("after install: %+v %v", state, err)
	}
	if msg, err := InstallGPGSchema(conn, "subschema"); err != nil || !strings.Contains(msg, "already installed") {
		t.Errorf("second install: %q %v", msg, err)
	}

	results, err := PublishGPGKeys(conn, GPGPublish{ContainerDN: "ou=pgp,dc=example,dc=com"}, []domain.GPGKey{key})
	if err != nil || len(results) != 1 || results[0].Err != nil || results[0].Action != "created" {
		t.Fatalf("publish: %+v %v", results, err)
	}
	dn := "nssoPgpFingerprint=" + key.Fingerprint + ",ou=pgp,dc=example,dc=com"
	if !server.Has(dn) {
		t.Fatalf("entry %s missing", dn)
	}
	if got := server.Get(dn, attrKey); len(got) != 1 || !strings.Contains(got[0], "PUBLIC KEY BLOCK") {
		t.Errorf("key attribute: %v", got)
	}
	if got := server.Get(dn, "objectClass"); len(got) != 2 || got[1] != GPGClassKey {
		t.Errorf("object classes: %v", got)
	}
	if got := server.Get(dn, attrRevoked); len(got) != 1 || got[0] != "FALSE" {
		t.Errorf("revoked: %v", got)
	}
	key.Revoked = true
	if results, err = PublishGPGKeys(conn, GPGPublish{ContainerDN: "ou=pgp,dc=example,dc=com"}, []domain.GPGKey{key}); err != nil || results[0].Action != "updated" {
		t.Fatalf("republish: %+v %v", results, err)
	}
	if got := server.Get(dn, attrRevoked); len(got) != 1 || got[0] != "TRUE" {
		t.Errorf("revoked after update: %v", got)
	}

	// attach to an existing person entry; publishing again replaces that key's value instead of duplicating it
	person := "uid=ada,ou=people,dc=example,dc=com"
	server.Add(person, map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"ada"}}, true)
	if results, err = PublishGPGKeys(conn, GPGPublish{TargetDN: person}, []domain.GPGKey{key}); err != nil || results[0].Err != nil || results[0].Action != "attached" {
		t.Fatalf("attach: %+v %v", results, err)
	}
	if results, err = PublishGPGKeys(conn, GPGPublish{TargetDN: person}, []domain.GPGKey{key}); err != nil || results[0].Action != "updated" {
		t.Fatalf("reattach: %+v %v", results, err)
	}
	if got := server.Get(person, attrKey); len(got) != 1 {
		t.Errorf("key values after republishing: %d", len(got))
	}
	if got := server.Get(person, "objectClass"); len(got) != 2 {
		t.Errorf("object classes on person: %v", got)
	}
	if got := server.Get(person, attrFPR); len(got) != 1 {
		t.Errorf("fingerprints duplicated: %v", got)
	}
	other := gpgKey(t, "Ada Two", "ada2@example.org")
	if _, err = PublishGPGKeys(conn, GPGPublish{TargetDN: person}, []domain.GPGKey{other}); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(person, attrKey); len(got) != 2 {
		t.Errorf("a person can hold several keys: %d", len(got))
	}
	if results, _ = PublishGPGKeys(conn, GPGPublish{TargetDN: "uid=nobody,dc=example,dc=com"}, []domain.GPGKey{key}); results[0].Err == nil {
		t.Error("attaching to a missing entry succeeded")
	}

	if _, err = PublishGPGKeys(conn, GPGPublish{}, []domain.GPGKey{key}); err == nil {
		t.Error("no target accepted")
	}
	if _, err = PublishGPGKeys(conn, GPGPublish{ContainerDN: "ou=a", TargetDN: "uid=b"}, []domain.GPGKey{key}); err == nil {
		t.Error("two targets accepted")
	}
	if _, err = PublishGPGKeys(conn, GPGPublish{ContainerDN: "not a dn"}, []domain.GPGKey{key}); err == nil {
		t.Error("bad DN accepted")
	}
}

func TestGPGInstallOpenLDAPStyleAndPartialSchema(t *testing.T) {
	server, conn := gpgDirectory(t)
	if _, err := InstallGPGSchema(conn, "openldap"); err != nil {
		t.Fatal(err)
	}
	if !server.Has("cn=nsso-pgp,cn=schema,cn=config") || len(server.Get("cn=nsso-pgp,cn=schema,cn=config", "olcAttributeTypes")) != 6 {
		t.Error("cn=config schema entry not created")
	}

	server, conn = gpgDirectory(t)
	server.Add("cn=subschema", map[string][]string{"objectClass": {"subschema"}, "attributeTypes": {"( 1.2.3 NAME 'nssoPgpKey' )"}}, true)
	if _, err := InstallGPGSchema(conn, "subschema"); err == nil || !strings.Contains(err.Error(), "partly installed") {
		t.Errorf("partial schema: %v", err)
	}
}
