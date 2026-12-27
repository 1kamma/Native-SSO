package httpserver

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"nativesso/internal/debugtrace"
	"net/http"
	"net/textproto"
	"strings"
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
	problemUnreachable = "could not connect to the server, or it did not answer as expected"
	problemNotAllowed  = "the address is not allowed by this server's outbound connection policy"
	problemTLSTrust    = "the server's TLS certificate is not signed by a trusted CA: add its CA chain to the source"
	problemTLSHost     = "the server's TLS certificate does not match the host name used to connect"
	problemTLSInvalid  = "the server's TLS certificate is expired or not valid"
)

// connectorFailureFloor is the least time a failed action takes to be reported, whatever the cause, so a refusal, a
// timeout and a service that answered with something unexpected cannot be told apart by how fast the answer came.
var connectorFailureFloor = 3 * time.Second

// Connector actions allow ten runs per administrator, refilling ten a minute. The synchronization API used by
// automation has a larger allowance.
const (
	connectorTestBurst = 10
	connectorTestRate  = 10.0 / 60
	connectorSyncBurst = 60
	connectorSyncRate  = 1.0
)

// connectorProblem turns an error from a connector into a message that says what kind of failure it was without
// saying which network condition caused it, and without showing what answered. Only failures that are about the
// intended service, and that the administrator can act on, keep their own message: a certificate that is not
// trusted, does not match the name or is expired (the handshake already happened, so they say nothing about a port
// that is not a TLS service), a rejected bind, and an LDAP, SMTP or RADIUS reply. Every other error, including one
// that is not recognised, is reported as "could not connect": a closed port, a filtered one, and an open one that
// speaks something else all look the same. The caller validates the source's own settings first and shows those
// errors as they are.
func connectorProblem(err error) (message string, network bool) {
	if err == nil {
		return "", false
	}
	var ldapErr *ldap.Error
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var smtpErr *textproto.Error
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "refusing to connect"):
		return problemNotAllowed, false
	case errors.As(err, &unknownAuthority):
		return problemTLSTrust, false
	case errors.As(err, &hostname):
		return problemTLSHost, false
	case errors.As(err, &invalid):
		return problemTLSInvalid, false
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
	}
	return problemUnreachable, true
}

// connectorFailure reports a failed connector action: the raw error goes to the log, the caller gets the category,
// and a failed connection is held to connectorFailureFloor counted from start. When an administrator has switched
// debugging on for the source (sourceID, "" for an action that has none), the failure is also written to that
// source's trace and the caller gets the real error: the person asking is the one who opted in to seeing it.
func (h *handler) connectorFailure(r *http.Request, start time.Time, action, sourceID string, err error) string {
	message, _ := connectorProblem(err)
	slog.Warn("connector action failed", "action", action, "error", err)
	if sourceID != "" && debugtrace.Active(debugtrace.CategorySource, sourceID) {
		debugtrace.Source(sourceID, "Action failed: "+action, "error", fmt.Sprintf("The action %s failed after %s.\nExact error:\n  %v\nShown to a user without debugging on: %s\n", action, time.Since(start).Round(time.Millisecond), err, message))
		message = "debugging is on for this source, so this is the exact error: " + err.Error()
	}
	if wait := connectorFailureFloor - time.Since(start); wait > 0 {
		select {
		case <-time.After(wait):
		case <-r.Context().Done():
		}
	}
	return message
}

// connectorTestAllowed limits how often one administrator can run connector actions, so they cannot be used to sweep
// a network quickly. It answers 429 and returns false when the allowance is used up.
func (h *handler) connectorTestAllowed(w http.ResponseWriter, session domain.Session) bool {
	if h.connectorAllow(session.User.ID) {
		return true
	}
	w.Header().Set("Retry-After", "30")
	http.Error(w, "too many connection tests; wait a moment", http.StatusTooManyRequests)
	return false
}

// connectorAllow takes one token from an administrator's connector-action allowance.
func (h *handler) connectorAllow(userID string) bool {
	return h.limiter.Allow("connector-test|"+userID, connectorTestBurst, connectorTestRate)
}
