package ldapserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"nativesso/internal/domain"
)

type fakeBackend struct{}

func (fakeBackend) Authenticate(_ context.Context, username, password string) (domain.User, error) {
	if username == "alice" && password == "secret" {
		return domain.User{ID: "u1", Username: username, Active: true}, nil
	}
	return domain.User{}, context.Canceled
}
func (fakeBackend) DirectorySnapshot(context.Context) (domain.DirectorySnapshot, error) {
	return domain.DirectorySnapshot{}, nil
}
func (fakeBackend) LDAPBindAllowed(context.Context, string, string) (bool, error)       { return true, nil }
func (fakeBackend) LDAPCredentialVersion(context.Context, string) (string, error)       { return "v1", nil }
func (fakeBackend) Audit(context.Context, string, string, string, map[string]any) error { return nil }

func TestSimpleBind(t *testing.T) {
	serverConnection, clientConnection := net.Pipe()
	_ = clientConnection.SetDeadline(time.Now().Add(5 * time.Second))
	server := New(Config{BaseDN: "dc=example,dc=com"}, fakeBackend{})
	go server.handleConnection(serverConnection)
	bindBody := append(encodeElement(0x02, encodeInteger(3)), encodeElement(0x04, []byte("uid=alice,ou=users,dc=example,dc=com"))...)
	bindBody = append(bindBody, encodeElement(0x80, []byte("secret"))...)
	if err := writeMessage(clientConnection, 4, encodeElement(0x60, bindBody)); err != nil {
		t.Fatal(err)
	}
	response, err := readElement(bufio.NewReader(clientConnection))
	if err != nil {
		t.Fatal(err)
	}
	parts, err := children(response.value)
	if err != nil || len(parts) < 2 || parts[1].tag != 0x61 {
		t.Fatalf("response %#v: %v", parts, err)
	}
	result, err := children(parts[1].value)
	if err != nil || decodeInteger(result[0].value) != 0 {
		t.Fatalf("bind result %#v: %v", result, err)
	}
	clientConnection.Close()
}

func TestFilterAndScope(t *testing.T) {
	values := attributes{"objectClass": {"top", "inetOrgPerson"}, "uid": {"Alice"}}
	equality := element{tag: 0xa3, value: append(encodeElement(0x04, []byte("uid")), encodeElement(0x04, []byte("alice"))...)}
	if !matchFilter(equality, values) {
		t.Fatal("case-insensitive equality did not match")
	}
	if !inScope("uid=alice,ou=users,dc=example,dc=com", "ou=users,dc=example,dc=com", 1) {
		t.Fatal("one-level scope did not match")
	}
	if inScope("uid=alice,ou=users,dc=example,dc=com", "dc=other,dc=com", 2) {
		t.Fatal("unrelated subtree matched")
	}
}

func TestBERLongLengthRoundTrip(t *testing.T) {
	original := encodeElement(0x04, make([]byte, 300))
	parsed, err := readElement(bufio.NewReaderSize(bytes.NewReader(original), len(original)))
	if err != nil || parsed.tag != 0x04 || len(parsed.value) != 300 {
		t.Fatalf("element %#v: %v", parsed, err)
	}
}

func TestSearchResultLimitDefaults(t *testing.T) {
	server := New(Config{BaseDN: "dc=example,dc=com"}, fakeBackend{})
	if server.config.SearchResultLimit != 1000 {
		t.Fatalf("unexpected default limit %d", server.config.SearchResultLimit)
	}
}

func TestStartTLSUpgradeThenBind(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverConnection, clientConnection := net.Pipe()
	_ = clientConnection.SetDeadline(time.Now().Add(5 * time.Second))
	server := New(Config{BaseDN: "dc=example,dc=com", TLSMode: "starttls", TLSCertFile: "configured", TLSKeyFile: "configured"}, fakeBackend{})
	server.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	go server.handleConnection(serverConnection)
	request := encodeElement(0x77, encodeElement(0x80, []byte("1.3.6.1.4.1.1466.20037")))
	if err = writeMessage(clientConnection, 1, request); err != nil {
		t.Fatal(err)
	}
	response, err := readElement(bufio.NewReader(clientConnection))
	if err != nil {
		t.Fatal(err)
	}
	parts, err := children(response.value)
	if err != nil || len(parts) < 2 || parts[1].tag != 0x78 {
		t.Fatalf("StartTLS response %#v: %v", parts, err)
	}
	result, err := children(parts[1].value)
	if err != nil || decodeInteger(result[0].value) != 0 {
		t.Fatalf("StartTLS result %#v: %v", result, err)
	}
	secure := tls.Client(clientConnection, &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true})
	if err = secure.Handshake(); err != nil {
		t.Fatal(err)
	}
	bindBody := append(encodeElement(0x02, encodeInteger(3)), encodeElement(0x04, []byte("uid=alice,ou=users,dc=example,dc=com"))...)
	bindBody = append(bindBody, encodeElement(0x80, []byte("secret"))...)
	if err = writeMessage(secure, 2, encodeElement(0x60, bindBody)); err != nil {
		t.Fatal(err)
	}
	response, err = readElement(bufio.NewReader(secure))
	if err != nil {
		t.Fatal(err)
	}
	parts, err = children(response.value)
	if err != nil || len(parts) < 2 {
		t.Fatalf("bind response %#v: %v", parts, err)
	}
	result, err = children(parts[1].value)
	if err != nil || decodeInteger(result[0].value) != 0 {
		t.Fatalf("bind result %#v: %v", result, err)
	}
	secure.Close()
}

func (fakeBackend) LoginBlocked(context.Context, string, string) (time.Duration, error) {
	return 0, nil
}
func (fakeBackend) RecordLoginFailure(context.Context, string, string) error { return nil }
