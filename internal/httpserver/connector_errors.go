package httpserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/go-ldap/ldap/v3"

	"nativesso/internal/domain"
)

// The "test connection", "inspect" and "synchronize" actions of connectors an administrator configures (LDAP and
// RADIUS sources, SMTP, SCIM, social sign-in) used to show the raw dial or TLS error. Those tell an open, a closed
// and a filtered port apart, and so make the action a port scanner for whoever can edit a source (LD-13, CR-13).
// They now show a fixed category, keep the raw error in the server log, take a minimum time when the connection
// fails, and are rate limited per user.

const (
	problemUnreachable = "could not connect to the server"
	problemTLS         = "the TLS connection or the server certificate was not accepted"
	problemNotAllowed  = "the address is not allowed by this server's outbound connection policy"
)

// connectorFailureFloor is the least time a failed connection takes to be reported, so a refused connection and a
// timeout cannot be told apart by how fast the answer came.
var connectorFailureFloor = 3 * time.Second

// connectorProblem turns an error from a connector into a message that says what kind of failure it was without
// saying which network condition caused it. Errors that are the application's own (a missing field, a bad value)
// pass through unchanged.
func connectorProblem(err error) (message string, network bool) {
	if err == nil {
		return "", false
	}
	var ldapErr *ldap.Error
	var tlsVerify *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var recordHeader tls.RecordHeaderError
	var smtpErr *textproto.Error
	var netErr net.Error
	var opErr *net.OpError
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "refusing to connect"):
		return problemNotAllowed, false
	case errors.As(err, &tlsVerify), errors.As(err, &unknownAuthority), errors.As(err, &hostname), errors.As(err, &invalid), errors.As(err, &recordHeader), strings.Contains(text, "tls:"), strings.Contains(text, "x509:"):
		return problemTLS, true
	case errors.As(err, &ldapErr):
		switch ldapErr.ResultCode {
		case ldap.ErrorNetwork, ldap.LDAPResultTimeLimitExceeded:
			return problemUnreachable, true
		case ldap.LDAPResultInvalidCredentials:
			return "the directory rejected the bind credentials", false
		}
		return fmt.Sprintf("the directory returned an error (LDAP result code %d)", ldapErr.ResultCode), false
	case errors.As(err, &smtpErr):
		return fmt.Sprintf("the mail server answered with an error (code %d)", smtpErr.Code), false
	case strings.Contains(text, "radius access-reject"):
		return "the RADIUS server rejected the login", false
	case errors.As(err, &netErr), errors.As(err, &opErr),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH),
		strings.Contains(text, "connection refused"), strings.Contains(text, "i/o timeout"), strings.Contains(text, "no such host"), strings.Contains(text, "no route to host"), strings.Contains(text, "connection reset"), strings.Contains(text, "network is unreachable"), strings.Contains(text, "timed out"), strings.Contains(text, "unexpected eof"):
		return problemUnreachable, true
	}
	return err.Error(), false
}

// connectorFailure reports a failed connector action: the raw error goes to the log, the caller gets the category,
// and a failed connection is held to connectorFailureFloor counted from start.
func (h *handler) connectorFailure(r *http.Request, start time.Time, action string, err error) string {
	message, network := connectorProblem(err)
	slog.Warn("connector action failed", "action", action, "error", err)
	if network {
		if wait := connectorFailureFloor - time.Since(start); wait > 0 {
			select {
			case <-time.After(wait):
			case <-r.Context().Done():
			}
		}
	}
	return message
}

// connectorTestAllowed limits how often one administrator can run connector actions, so they cannot be used to sweep
// a network quickly. It answers 429 and returns false when the allowance is used up.
func (h *handler) connectorTestAllowed(w http.ResponseWriter, session domain.Session) bool {
	if h.limiter.Allow("connector-test|"+session.User.ID, 10, 10.0/60) {
		return true
	}
	w.Header().Set("Retry-After", "30")
	http.Error(w, "too many connection tests; wait a moment", http.StatusTooManyRequests)
	return false
}
