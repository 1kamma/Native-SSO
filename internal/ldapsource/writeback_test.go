package ldapsource

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"nativesso/internal/domain"
	"nativesso/internal/testldap"
)

const writerDN = "cn=writer,dc=example,dc=com"

func directory(t *testing.T, tlsConfig *tls.Config) (*testldap.Server, domain.LDAPSource) {
	t.Helper()
	server := testldap.Start(t, tlsConfig)
	server.Add(writerDN, map[string][]string{"cn": {"writer"}, "userPassword": {"writer-secret"}}, true)
	server.Add("cn=reader,dc=example,dc=com", map[string][]string{"cn": {"reader"}, "userPassword": {"reader-secret"}}, false)
	server.Add("uid=alice,ou=users,dc=example,dc=com", map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"alice"}, "cn": {"Alice"}, "mail": {"alice@example.com"}, "userPassword": {"old-password-1"}}, false)
	source := validSource()
	source.URL, source.BindDN, source.BindPassword, source.EmailAttr, source.DisplayNameAttr = server.URL, writerDN, "writer-secret", "mail", "cn"
	return server, source
}

func TestPasswordModifyWriteBack(t *testing.T) {
	server, source := directory(t, nil)
	source.PasswordWrite = domain.LDAPPasswordModify
	if err := SetPassword(source, "alice", "new-password-123"); err != nil {
		t.Fatal(err)
	}
	if got := server.Get("uid=alice,ou=users,dc=example,dc=com", "userPassword"); len(got) != 1 || got[0] != "new-password-123" {
		t.Fatalf("directory password %v", got)
	}
	if err := Authenticate(source, "alice", "new-password-123"); err != nil {
		t.Fatalf("new password does not bind: %v", err)
	}
	if err := Authenticate(source, "alice", "old-password-1"); err == nil {
		t.Fatal("old password still binds")
	}
}

func TestWriteBackIsOffUnlessEnabled(t *testing.T) {
	server, source := directory(t, nil)
	if err := SetPassword(source, "alice", "new-password-123"); err == nil {
		t.Fatal("password written with write-back disabled")
	}
	name := "Mallory"
	if err := UpdateProfile(source, "alice", ProfileChange{DisplayName: &name}); err == nil {
		t.Fatal("profile written with write-back disabled")
	}
	if got := server.Get("uid=alice,ou=users,dc=example,dc=com", "cn"); got[0] != "Alice" {
		t.Fatalf("directory changed: %v", got)
	}
}

func TestDirectoryRefusalIsReported(t *testing.T) {
	_, source := directory(t, nil)
	source.BindDN, source.BindPassword, source.PasswordWrite = "cn=reader,dc=example,dc=com", "reader-secret", domain.LDAPPasswordModify
	if err := SetPassword(source, "alice", "new-password-123"); err == nil || !strings.Contains(err.Error(), "Insufficient Access") {
		t.Fatalf("read-only bind account: %v", err)
	}
	if err := SetPassword(source, "nobody", "new-password-123"); err == nil {
		t.Fatal("unknown user accepted")
	}
}

func TestProfileWriteBack(t *testing.T) {
	server, source := directory(t, nil)
	source.WriteProfile = true
	name, email := "Alice Cohen", "alice.cohen@example.com"
	if err := UpdateProfile(source, "alice", ProfileChange{Email: &email, DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	dn := "uid=alice,ou=users,dc=example,dc=com"
	if got := server.Get(dn, "cn"); len(got) != 1 || got[0] != name {
		t.Fatalf("cn %v", got)
	}
	if got := server.Get(dn, "mail"); len(got) != 1 || got[0] != email {
		t.Fatalf("mail %v", got)
	}
	empty := ""
	if err := UpdateProfile(source, "alice", ProfileChange{Email: &empty}); err != nil {
		t.Fatal(err)
	}
	if got := server.Get(dn, "mail"); len(got) != 0 {
		t.Fatalf("mail not removed: %v", got)
	}
	source.EmailAttr = ""
	if err := UpdateProfile(source, "alice", ProfileChange{Email: &email}); err == nil {
		t.Fatal("wrote an email without a mapped attribute")
	}
}

func TestActiveDirectoryPasswordWriteBack(t *testing.T) {
	serverTLS, caPEM := selfSignedTLS(t)
	server, source := directory(t, serverTLS)
	source.CAPEM, source.PasswordWrite = caPEM, domain.LDAPPasswordAD
	if err := SetPassword(source, "alice", "new-password-123"); err != nil {
		t.Fatal(err)
	}
	got := server.Get("uid=alice,ou=users,dc=example,dc=com", "unicodePwd")
	if len(got) != 1 || got[0] != adPassword("new-password-123") {
		t.Fatalf("unicodePwd %q", got)
	}
	raw := []byte(got[0])
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	if decoded := string(utf16.Decode(units)); decoded != `"new-password-123"` {
		t.Fatalf("decoded unicodePwd %q", decoded)
	}
}

func TestWriteBackValidation(t *testing.T) {
	source := validSource()
	source.PasswordWrite = "plaintext"
	if err := Validate(source); err == nil {
		t.Fatal("accepted an unknown password mode")
	}
	source.PasswordWrite = domain.LDAPPasswordModify
	if err := Validate(source); err == nil {
		t.Fatal("accepted write-back without a bind account")
	}
	source.PasswordWrite, source.WriteProfile = "", true
	if err := Validate(source); err == nil {
		t.Fatal("accepted profile write-back without a bind account")
	}
	source.BindDN, source.BindPassword = writerDN, "secret"
	if err := Validate(source); err != nil {
		t.Fatal(err)
	}
	source.URL, source.PasswordWrite = "ldap://127.0.0.1:389", domain.LDAPPasswordAD
	if err := Validate(source); err == nil {
		t.Fatal("accepted Active Directory password write-back without encryption")
	}
}

func selfSignedTLS(t *testing.T) (*tls.Config, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
