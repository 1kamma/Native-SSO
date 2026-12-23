package testldap

import (
	"crypto/tls"
	"encoding/pem"
	"net/http/httptest"
	"testing"
)

// StartTLSDirectory serves LDAPS with a trusted loopback test certificate.
func StartTLSDirectory(t *testing.T) (*Server, string) {
	t.Helper()
	source := httptest.NewTLSServer(nil)
	defer source.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: source.Certificate().Raw})
	return Start(t, &tls.Config{Certificates: source.TLS.Certificates, MinVersion: tls.VersionTLS12}), string(ca)
}
