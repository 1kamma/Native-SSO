package httpserver

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"nativesso/internal/domain"
)

// LD-13: the message must not say which network condition caused a failed connection.
func TestConnectorProblemHidesTheNetworkCondition(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 22}, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	for name, err := range map[string]error{
		"refused":          refused,
		"timeout":          fmt.Errorf("LDAP connect: %w", &net.OpError{Op: "dial", Err: context.DeadlineExceeded}),
		"i/o timeout text": errors.New("dial tcp 10.1.2.3:636: i/o timeout"),
		"no such host":     &net.DNSError{Err: "no such host", Name: "ldap.internal", IsNotFound: true},
		"unreachable":      fmt.Errorf("connect to RADIUS server: %w", &net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}),
		"eof":              fmt.Errorf("read: %w", errors.New("unexpected EOF")),
		"url error":        &url.Error{Op: "Get", URL: "https://10.0.0.5:8443/scim", Err: refused},
		"ldap network":     &ldap.Error{ResultCode: ldap.ErrorNetwork, Err: errors.New("dial tcp 10.1.2.3:389: connect: connection refused")},
	} {
		message, network := connectorProblem(err)
		if message != problemUnreachable || !network {
			t.Errorf("%s: %q (network %v)", name, message, network)
		}
		for _, leak := range []string{"10.", "refused", "timeout", "no such host", "ldap.internal", "dial", "EOF"} {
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
		"certificate":    {x509.UnknownAuthorityError{}, problemTLS, true},
		"tls text":       {errors.New("tls: first record does not look like a TLS handshake"), problemTLS, true},
		"egress policy":  {errors.New("dial tcp: refusing to connect to 169.254.169.254"), problemNotAllowed, false},
		"bind rejected":  {&ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: errors.New("invalid credentials")}, "the directory rejected the bind credentials", false},
		"other ldap":     {&ldap.Error{ResultCode: ldap.LDAPResultInsufficientAccessRights, Err: errors.New("denied")}, "the directory returned an error (LDAP result code 50)", false},
		"smtp":           {&textproto.Error{Code: 535, Msg: "5.7.8 secret banner text"}, "the mail server answered with an error (code 535)", false},
		"radius reject":  {errors.New("RADIUS Access-Reject"), "the RADIUS server rejected the login", false},
		"own validation": {errors.New("RADIUS shared secret must contain at least 16 characters"), "RADIUS shared secret must contain at least 16 characters", false},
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
