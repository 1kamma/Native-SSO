package httpserver

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"nativesso/internal/domain"
)

// LD-13: whatever went wrong on the way to a service that is not the intended one, the message is the same.
func TestConnectorProblemHidesWhatAnswered(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 22}, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	for name, err := range map[string]error{
		"refused":             refused,
		"timeout":             fmt.Errorf("LDAP connect: %w", &net.OpError{Op: "dial", Err: context.DeadlineExceeded}),
		"i/o timeout text":    errors.New("dial tcp 10.1.2.3:636: i/o timeout"),
		"client timeout":      errors.New("GET /Users: Get \"http://10.1.2.3:8080/Users\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)"),
		"bare EOF":            errors.New("EOF"),
		"broken pipe":         errors.New("write tcp 10.0.0.1:5->10.1.2.3:25: write: broken pipe"),
		"server misbehaving":  errors.New("lookup ldap.internal on 10.0.0.2:53: server misbehaving"),
		"no such host":        &net.DNSError{Err: "no such host", Name: "ldap.internal", IsNotFound: true},
		"unreachable":         fmt.Errorf("connect to RADIUS server: %w", &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}),
		"url error":           &url.Error{Op: "Get", URL: "https://10.0.0.5:8443/scim", Err: refused},
		"ldap network":        &ldap.Error{ResultCode: ldap.ErrorNetwork, Err: errors.New("dial tcp 10.1.2.3:389: connect: connection refused")},
		"not TLS (open port)": errors.New("tls: first record does not look like a TLS handshake"),
		"http status (open)":  errors.New("GET /Users answered 404 Not Found: <html>nginx</html>"),
		"http 200 not scim":   errors.New("GET /ServiceProviderConfig answered 200 OK: invalid JSON"),
		"anything unexpected": errors.New("ber: invalid tag at offset 3"),
	} {
		message, network := connectorProblem(err)
		if message != problemUnreachable || !network {
			t.Errorf("%s: %q (network %v)", name, message, network)
		}
		for _, leak := range []string{"10.", "refused", "timeout", "no such host", "ldap.internal", "dial", "EOF", "404", "nginx", "tls", "pipe"} {
			if strings.Contains(message, leak) {
				t.Errorf("%s: the message leaks %q: %s", name, leak, message)
			}
		}
	}
}

func TestConnectorProblemCategories(t *testing.T) {
	for name, tc := range map[string]struct {
		err     error
		want    string
		network bool
	}{
		"unknown CA":    {x509.UnknownAuthorityError{}, problemTLSTrust, false},
		"wrong host":    {x509.HostnameError{Certificate: &x509.Certificate{}, Host: "ldap.example.com"}, problemTLSHost, false},
		"expired":       {x509.CertificateInvalidError{Reason: x509.Expired}, problemTLSInvalid, false},
		"egress policy": {errors.New("dial tcp: refusing to connect to 169.254.169.254"), problemNotAllowed, false},
		"bind rejected": {&ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: errors.New("invalid credentials")}, "the directory rejected the bind credentials", false},
		"other ldap":    {&ldap.Error{ResultCode: ldap.LDAPResultInsufficientAccessRights, Err: errors.New("denied")}, "the directory returned an error (LDAP result code 50)", false},
		"smtp":          {&textproto.Error{Code: 535, Msg: "5.7.8 secret banner text"}, "the mail server answered with an error (code 535)", false},
		"radius reject": {errors.New("RADIUS Access-Reject"), "the RADIUS server rejected the login", false},
	} {
		got, network := connectorProblem(tc.err)
		if got != tc.want || network != tc.network {
			t.Errorf("%s: %q (network %v), want %q (%v)", name, got, network, tc.want, tc.network)
		}
	}
	if m, _ := connectorProblem(nil); m != "" {
		t.Error("nil gave a message")
	}
}

// Every failure takes at least the floor, so how fast the answer came says nothing about what answered.
func TestConnectorFailureHasAMinimumTime(t *testing.T) {
	old := connectorFailureFloor
	connectorFailureFloor = 300 * time.Millisecond
	t.Cleanup(func() { connectorFailureFloor = old })
	h := &handler{}
	for name, err := range map[string]error{"refused": syscall.ECONNREFUSED, "unexpected": errors.New("ber: invalid tag"), "bind": &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: errors.New("x")}} {
		start := time.Now()
		h.connectorFailure(httptest.NewRequest("POST", "/", nil), start, "test", "", err)
		if elapsed := time.Since(start); elapsed < 250*time.Millisecond {
			t.Errorf("%s was reported after %v", name, elapsed)
		}
	}
}

// A test action against a closed port shows the fixed category, not the address or the OS error, and one
// administrator cannot run them without limit.
func TestConnectorActionsAreGenericAndRateLimited(t *testing.T) {
	old := connectorFailureFloor
	connectorFailureFloor = 0
	t.Cleanup(func() { connectorFailureFloor = old })
	f := newOIDCFixture(t)
	f.login()
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	source, err := f.db.CreateRADIUSSource(ctx, admin.ID, domain.RADIUSSource{Name: "Probe", Server: "127.0.0.1:1", Secret: "a-long-shared-secret-1", TimeoutSecs: 1, Active: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	post := func() (*http.Response, string) {
		return f.post("/admin/sources/radius/test", url.Values{"source_id": {source.ID}, "username": {"u"}, "password": {"p"}})
	}
	resp, body := post()
	shown := ""
	if i := strings.Index(body, `<div class="error">`); i >= 0 {
		shown = body[i:]
		shown = shown[:strings.Index(shown, "</div>")]
	}
	if resp.StatusCode == http.StatusTooManyRequests || !strings.Contains(shown, problemUnreachable) || strings.Contains(shown, "127.0.0.1") || strings.Contains(strings.ToLower(shown), "refused") {
		t.Fatalf("the first probe: %d, error shown: %q", resp.StatusCode, shown)
	}
	limited := false
	for i := 0; i < 20 && !limited; i++ {
		resp, _ = post()
		limited = resp.StatusCode == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("connection tests were never rate limited")
	}
}
