package ldapsource

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	ldap "github.com/go-ldap/ldap/v3"

	"nativesso/internal/debugtrace"
)

// conn is an LDAP connection that records what it does while an administrator has switched debugging on for the
// source (see package debugtrace). Passwords and other credential attributes never reach the trace.
type conn struct {
	*ldap.Conn
	id string
}

func (c *conn) tracing() bool { return debugtrace.Active(debugtrace.CategorySource, c.id) }

const (
	traceEntries     = 20 // entries of a result shown in full
	traceValueLength = 240
)

var scopes = map[int]string{ldap.ScopeBaseObject: "base object", ldap.ScopeSingleLevel: "one level", ldap.ScopeWholeSubtree: "whole subtree"}

func (c *conn) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	started := time.Now()
	result, err := c.Conn.Search(request)
	if !c.tracing() {
		return result, err
	}
	var d strings.Builder
	fmt.Fprintf(&d, "Request\n  base DN: %q\n  scope: %s\n  filter: %s\n  attributes: %s\n  size limit: %d, time limit: %ds\n", request.BaseDN, scopes[request.Scope], request.Filter, attributeList(request.Attributes), request.SizeLimit, request.TimeLimit)
	for _, control := range request.Controls {
		fmt.Fprintf(&d, "  control: %s\n", control.String())
	}
	elapsed := time.Since(started).Round(time.Millisecond)
	if err != nil {
		fmt.Fprintf(&d, "Error after %s\n  %s\n", elapsed, describeError(err))
		if result != nil && len(result.Entries) > 0 {
			fmt.Fprintf(&d, "  (%d entries had arrived)\n", len(result.Entries))
		}
		debugtrace.Source(c.id, "LDAP search "+request.BaseDN, "error: "+describeError(err), d.String())
		return result, err
	}
	fmt.Fprintf(&d, "Result after %s\n  %d entries\n", elapsed, len(result.Entries))
	d.WriteString(describeEntries(result.Entries, traceEntries))
	debugtrace.Source(c.id, "LDAP search "+request.BaseDN, fmt.Sprintf("%d entries", len(result.Entries)), d.String())
	return result, nil
}

func (c *conn) Bind(username, password string) error {
	started := time.Now()
	err := c.Conn.Bind(username, password)
	if c.tracing() {
		who := fmt.Sprintf("%q", username)
		if username == "" {
			who = "(anonymous)"
		}
		outcome := "ok"
		detail := fmt.Sprintf("Bind as %s, password %s\nResult after %s\n  success\n", who, debugtrace.Redacted, time.Since(started).Round(time.Millisecond))
		if err != nil {
			outcome = "error: " + describeError(err)
			detail = fmt.Sprintf("Bind as %s, password %s\nResult after %s\n  %s\n", who, debugtrace.Redacted, time.Since(started).Round(time.Millisecond), describeError(err))
		}
		debugtrace.Source(c.id, "LDAP bind", outcome, detail)
	}
	return err
}

func (c *conn) StartTLS(config *tls.Config) error {
	started := time.Now()
	err := c.Conn.StartTLS(config)
	if c.tracing() {
		detail := fmt.Sprintf("StartTLS, server name %q\nResult after %s\n", config.ServerName, time.Since(started).Round(time.Millisecond))
		outcome := "ok"
		if err != nil {
			outcome = "error: " + describeError(err)
			detail += "  " + describeError(err) + "\n" + describeTLSError(err)
		} else {
			detail += c.tlsSummary()
		}
		debugtrace.Source(c.id, "LDAP StartTLS", outcome, detail)
	}
	return err
}

func (c *conn) Add(request *ldap.AddRequest) error {
	err := c.Conn.Add(request)
	if c.tracing() {
		var d strings.Builder
		fmt.Fprintf(&d, "Add entry %q\n", request.DN)
		for _, attribute := range request.Attributes {
			fmt.Fprintf(&d, "  %s: %s\n", attribute.Type, valueList(attribute.Type, attribute.Vals))
		}
		traceWrite(c.id, "LDAP add", request.DN, err, &d)
	}
	return err
}

func (c *conn) Modify(request *ldap.ModifyRequest) error {
	err := c.Conn.Modify(request)
	if c.tracing() {
		var d strings.Builder
		fmt.Fprintf(&d, "Modify entry %q\n", request.DN)
		for _, change := range request.Changes {
			operation := map[uint]string{ldap.AddAttribute: "add", ldap.DeleteAttribute: "delete", ldap.ReplaceAttribute: "replace", ldap.IncrementAttribute: "increment"}[change.Operation]
			fmt.Fprintf(&d, "  %s %s: %s\n", operation, change.Modification.Type, valueList(change.Modification.Type, change.Modification.Vals))
		}
		traceWrite(c.id, "LDAP modify", request.DN, err, &d)
	}
	return err
}

func (c *conn) Del(request *ldap.DelRequest) error {
	err := c.Conn.Del(request)
	if c.tracing() {
		var d strings.Builder
		fmt.Fprintf(&d, "Delete entry %q\n", request.DN)
		traceWrite(c.id, "LDAP delete", request.DN, err, &d)
	}
	return err
}

func (c *conn) PasswordModify(request *ldap.PasswordModifyRequest) (*ldap.PasswordModifyResult, error) {
	result, err := c.Conn.PasswordModify(request)
	if c.tracing() {
		var d strings.Builder
		fmt.Fprintf(&d, "Password Modify for %q, old password %s, new password %s\n", request.UserIdentity, debugtrace.Redacted, debugtrace.Redacted)
		traceWrite(c.id, "LDAP password modify", request.UserIdentity, err, &d)
	}
	return result, err
}

func traceWrite(id, event, target string, err error, d *strings.Builder) {
	outcome := "ok"
	if err != nil {
		outcome = "error: " + describeError(err)
		fmt.Fprintf(d, "Error\n  %s\n", describeError(err))
	} else {
		d.WriteString("Result\n  success\n")
	}
	debugtrace.Source(id, event+" "+target, outcome, d.String())
}

// describeError names the LDAP result code of an error as well as its text.
func describeError(err error) string {
	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		name := ldap.LDAPResultCodeMap[ldapErr.ResultCode]
		if name == "" {
			name = "unknown"
		}
		return fmt.Sprintf("LDAP result %d (%s): %v", ldapErr.ResultCode, name, err)
	}
	return err.Error()
}

// describeTLSError explains a failed certificate check with what the server presented.
func describeTLSError(err error) string {
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &unknown):
		return "  The server's certificate is not signed by a CA this server trusts.\n" + certificateLine("  presented", unknown.Cert) + "  Add the CA that signed it to the source's trusted CA chain.\n"
	case errors.As(err, &host):
		return "  The certificate does not match the host name used to connect.\n" + certificateLine("  presented", host.Certificate) + fmt.Sprintf("  host name used: %s\n", host.Host)
	case errors.As(err, &invalid):
		return fmt.Sprintf("  The certificate is not valid (%v).\n", invalid.Reason) + certificateLine("  presented", invalid.Cert)
	}
	return ""
}

func certificateLine(label string, cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	return fmt.Sprintf("%s: subject %q, issuer %q, valid %s to %s, names %v\n", label, cert.Subject.String(), cert.Issuer.String(), cert.NotBefore.UTC().Format("2006-01-02"), cert.NotAfter.UTC().Format("2006-01-02"), append([]string{cert.Subject.CommonName}, cert.DNSNames...))
}

// tlsSummary describes the TLS session of an established connection.
func (c *conn) tlsSummary() string {
	state, ok := c.Conn.TLSConnectionState()
	if !ok {
		return ""
	}
	var d strings.Builder
	fmt.Fprintf(&d, "  TLS %s, cipher %s\n", tls.VersionName(state.Version), tls.CipherSuiteName(state.CipherSuite))
	if len(state.PeerCertificates) > 0 {
		d.WriteString(certificateLine("  server certificate", state.PeerCertificates[0]))
	}
	return d.String()
}

func attributeList(attributes []string) string {
	if len(attributes) == 0 {
		return "(all user attributes)"
	}
	return strings.Join(attributes, ", ")
}

// describeEntries shows the first entries of a result with their attributes. Credential attributes are replaced,
// long values are cut, and values that are not text are summarised.
func describeEntries(entries []*ldap.Entry, limit int) string {
	var d strings.Builder
	for i, entry := range entries {
		if i == limit {
			fmt.Fprintf(&d, "  … %d more entries not shown\n", len(entries)-limit)
			break
		}
		fmt.Fprintf(&d, "  entry %d: %s\n", i+1, entry.DN)
		for _, attribute := range entry.Attributes {
			fmt.Fprintf(&d, "    %s: %s\n", attribute.Name, valueList(attribute.Name, attribute.ByteValues))
		}
	}
	return d.String()
}

func valueList[T ~string | ~[]byte](name string, values []T) string {
	if IsSecretAttribute(name) || debugtrace.IsSecretName(name) {
		return debugtrace.Redacted
	}
	shown := make([]string, 0, len(values))
	for _, value := range values {
		shown = append(shown, printable([]byte(value)))
	}
	return strings.Join(shown, " | ")
}

func printable(value []byte) string {
	if utf8.Valid(value) && !strings.ContainsFunc(string(value), func(r rune) bool { return unicode.IsControl(r) && r != '\t' }) {
		text := string(value)
		if runes := []rune(text); len(runes) > traceValueLength {
			text = string(runes[:traceValueLength]) + fmt.Sprintf("… (%d characters)", len(runes))
		}
		return text
	}
	head := value
	if len(head) > 16 {
		head = head[:16]
	}
	return fmt.Sprintf("<binary, %d bytes, starts %x>", len(value), head)
}
