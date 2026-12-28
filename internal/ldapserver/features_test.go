package ldapserver

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"nativesso/internal/domain"
)

type directoryBackend struct {
	snapshot domain.DirectorySnapshot
	allowed  map[string]bool   // userID -> may bind under the policy
	versions map[string]string // userID -> credential version; nil means a constant one
}

func (b directoryBackend) LDAPCredentialVersion(_ context.Context, userID string) (string, error) {
	return b.versions[userID], nil
}

func (b directoryBackend) LDAPBindAllowed(_ context.Context, userID, groupID string) (bool, error) {
	return b.allowed[userID], nil
}

func (directoryBackend) Authenticate(_ context.Context, username, password string) (domain.User, error) {
	if username == "alice" && password == "secret" {
		return domain.User{ID: "u1", Username: "alice", Active: true}, nil
	}
	return domain.User{}, context.Canceled
}
func (b directoryBackend) DirectorySnapshot(context.Context) (domain.DirectorySnapshot, error) {
	return b.snapshot, nil
}
func (directoryBackend) Audit(context.Context, string, string, string, map[string]any) error {
	return nil
}

// dial serves one connection over real loopback TCP.
func dial(t *testing.T, config Config, backend Backend) (net.Conn, *bufio.Reader) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	server := New(config, backend)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			server.handleConnection(c)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn, bufio.NewReader(conn)
}

func saslBindRequest(mech string, credentials string) []byte {
	sasl := encodeElement(0xa3, append(encodeElement(0x04, []byte(mech)), encodeElement(0x04, []byte(credentials))...))
	body := append(append(encodeElement(0x02, encodeInteger(3)), encodeElement(0x04, nil)...), sasl...)
	return encodeElement(0x60, body)
}

func bindResult(t *testing.T, r *bufio.Reader) int {
	t.Helper()
	msg, err := readElement(r)
	if err != nil {
		t.Fatal(err)
	}
	parts, _ := children(msg.value)
	if parts[1].tag != 0x61 {
		t.Fatalf("unexpected response tag %#x", parts[1].tag)
	}
	result, _ := children(parts[1].value)
	return decodeInteger(result[0].value)
}

func TestSASLPlainBind(t *testing.T) {
	conn, r := dial(t, Config{BaseDN: "dc=example,dc=com"}, directoryBackend{})
	for _, c := range []struct {
		creds string
		want  int
	}{
		{"\x00alice\x00secret", 0},
		{"\x00alice\x00wrong", 49},
		{"bob\x00alice\x00secret", 49}, // impersonation attempt
		{"alice\x00alice\x00secret", 0},
		{"\x00uid=alice,ou=users,dc=example,dc=com\x00secret", 0},
		{"malformed", 49},
	} {
		if err := writeMessage(conn, 1, saslBindRequest("PLAIN", c.creds)); err != nil {
			t.Fatal(err)
		}
		if got := bindResult(t, r); got != c.want {
			t.Errorf("%q: result %d, want %d", c.creds, got, c.want)
		}
	}
	if err := writeMessage(conn, 2, saslBindRequest("CRAM-MD5", "x")); err != nil {
		t.Fatal(err)
	}
	if got := bindResult(t, r); got != 7 {
		t.Errorf("unsupported mechanism: %d", got)
	}

	// PLAIN over an unencrypted non-loopback connection is refused before the password is looked at
	server := New(Config{BaseDN: "dc=example,dc=com"}, directoryBackend{})
	if _, _, code := server.saslBind(context.Background(), element{value: encodeElement(0x04, []byte("PLAIN"))}, "10.0.0.5:1234", false); code != 13 {
		t.Errorf("cleartext non-loopback: %d", code)
	}
	cred := append(encodeElement(0x04, []byte("PLAIN")), encodeElement(0x04, []byte("\x00alice\x00secret"))...)
	if _, _, code := server.saslBind(context.Background(), element{value: cred}, "10.0.0.5:1234", true); code != 0 {
		t.Errorf("TLS non-loopback: %d", code)
	}
}

func searchRequest(base string, scope int, filter []byte, pagedSize int, cookie string, attrs ...string) []byte {
	var attrSeq []byte
	for _, a := range attrs {
		attrSeq = append(attrSeq, encodeElement(0x04, []byte(a))...)
	}
	body := encodeElement(0x04, []byte(base))
	body = append(body, encodeElement(0x0a, []byte{byte(scope)})...)
	body = append(body, encodeElement(0x0a, []byte{0})...)
	body = append(body, encodeElement(0x02, encodeInteger(0))...)
	body = append(body, encodeElement(0x02, encodeInteger(0))...)
	body = append(body, encodeElement(0x01, []byte{0})...)
	body = append(body, filter...)
	body = append(body, encodeElement(0x30, attrSeq)...)
	msg := append(encodeElement(0x02, encodeInteger(9)), encodeElement(0x63, body)...)
	if pagedSize > 0 {
		value := encodeElement(0x30, append(encodeElement(0x02, encodeInteger(pagedSize)), encodeElement(0x04, []byte(cookie))...))
		control := encodeElement(0x30, append(encodeElement(0x04, []byte(pagedResultsOID)), encodeElement(0x04, value)...))
		msg = append(msg, encodeElement(0xa0, control)...)
	}
	return encodeElement(0x30, msg)
}

func equality(attr, value string) []byte {
	return encodeElement(0xa3, append(encodeElement(0x04, []byte(attr)), encodeElement(0x04, []byte(value))...))
}

// readSearch collects entry DNs and the paging cookie from one search.
func readSearch(t *testing.T, r *bufio.Reader) (dns []string, entries map[string]map[string][]string, cookie string, code int) {
	t.Helper()
	entries = map[string]map[string][]string{}
	for {
		msg, err := readElement(r)
		if err != nil {
			t.Fatal(err)
		}
		parts, _ := children(msg.value)
		switch parts[1].tag {
		case 0x64:
			f, _ := children(parts[1].value)
			dn := string(f[0].value)
			dns = append(dns, dn)
			entries[dn] = map[string][]string{}
			attrs, _ := children(f[1].value)
			for _, a := range attrs {
				pa, _ := children(a.value)
				vals, _ := children(pa[1].value)
				for _, v := range vals {
					entries[dn][string(pa[0].value)] = append(entries[dn][string(pa[0].value)], string(v.value))
				}
			}
		case 0x65:
			res, _ := children(parts[1].value)
			code = decodeInteger(res[0].value)
			if len(parts) > 2 && parts[2].tag == 0xa0 {
				controls, _ := children(parts[2].value)
				fields, _ := children(controls[0].value)
				inner, _ := children(fields[1].value)
				seq, _ := children(inner[0].value)
				cookie = string(seq[1].value)
			}
			return
		}
	}
}

func manyUsers(n int) domain.DirectorySnapshot {
	var s domain.DirectorySnapshot
	for i := 0; i < n; i++ {
		s.Users = append(s.Users, domain.User{ID: fmt.Sprint(i), Username: fmt.Sprintf("user%02d", i), DisplayName: fmt.Sprintf("User %02d", i), Active: true})
	}
	return s
}

func TestPagedResults(t *testing.T) {
	conn, r := dial(t, Config{BaseDN: "dc=example,dc=com", AllowAnonymous: true, SearchResultLimit: 100}, directoryBackend{snapshot: manyUsers(7)})
	filter := equality("objectClass", "inetOrgPerson")
	var all []string
	cookie := ""
	for page := 0; ; page++ {
		if page > 10 {
			t.Fatal("paging did not terminate")
		}
		if err := writeMessageRaw(conn, searchRequest("dc=example,dc=com", 2, filter, 3, cookie)); err != nil {
			t.Fatal(err)
		}
		dns, _, next, code := readSearch(t, r)
		if code != 0 {
			t.Fatalf("page %d result %d", page, code)
		}
		if len(dns) > 3 {
			t.Fatalf("page %d returned %d entries", page, len(dns))
		}
		all = append(all, dns...)
		if next == "" {
			break
		}
		cookie = next
	}
	if len(all) != 7 {
		t.Fatalf("paged search returned %d entries, want 7: %v", len(all), all)
	}
	seen := map[string]bool{}
	for _, dn := range all {
		if seen[dn] {
			t.Errorf("duplicate %s across pages", dn)
		}
		seen[dn] = true
	}

	// a forged cookie is rejected, a zero page size is rejected
	if err := writeMessageRaw(conn, searchRequest("dc=example,dc=com", 2, filter, 3, "../../etc")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, code := readSearch(t, r); code != 2 {
		t.Errorf("forged cookie result %d", code)
	}
	if err := writeMessageRaw(conn, searchRequest("dc=example,dc=com", 2, filter, 0, "")); err != nil {
		t.Fatal(err)
	}
	if dns, _, _, code := readSearch(t, r); code != 0 || len(dns) != 7 {
		t.Errorf("an unpaged search must return everything within the limit: %d entries code %d", len(dns), code)
	}
}

func writeMessageRaw(conn net.Conn, message []byte) error { _, err := conn.Write(message); return err }

func TestSubstringFilterADCompatAndNestedMemberOf(t *testing.T) {
	snapshot := domain.DirectorySnapshot{
		Users:  []domain.User{{ID: "1", Username: "alice", DisplayName: "Alice Liddell", Email: "alice@example.com", Active: true}, {ID: "2", Username: "bob", DisplayName: "Bob", Active: true}},
		Groups: []domain.LDAPGroup{{Name: "Staff", Members: []string{"alice"}, Children: []string{}}, {Name: "Everyone", Children: []string{"Staff"}}},
	}
	conn, r := dial(t, Config{BaseDN: "dc=example,dc=com", AllowAnonymous: true, AnonAttributes: []string{"uid", "cn", "sAMAccountName", "userPrincipalName", "displayName", "memberOf"}, Compat: "ad", SearchResultLimit: 100}, directoryBackend{snapshot: snapshot})
	sub := func(attr string, pieces ...[]byte) []byte {
		var p []byte
		for _, x := range pieces {
			p = append(p, x...)
		}
		return encodeElement(0xa4, append(encodeElement(0x04, []byte(attr)), encodeElement(0x30, p)...))
	}
	// (cn=*lidd*)
	if err := writeMessageRaw(conn, searchRequest("ou=users,dc=example,dc=com", 1, sub("cn", encodeElement(0x81, []byte("lidd"))), 0, "")); err != nil {
		t.Fatal(err)
	}
	dns, entries, _, _ := readSearch(t, r)
	if len(dns) != 1 || !strings.HasPrefix(dns[0], "uid=alice,") {
		t.Fatalf("substring filter: %v", dns)
	}
	a := entries[dns[0]]
	if a["sAMAccountName"][0] != "alice" || a["userPrincipalName"][0] != "alice@example.com" || a["displayName"][0] != "Alice Liddell" {
		t.Errorf("AD attributes: %v", a)
	}
	if len(a["memberOf"]) != 2 || a["memberOf"][0] != "cn=Everyone,ou=groups,dc=example,dc=com" || a["memberOf"][1] != "cn=Staff,ou=groups,dc=example,dc=com" {
		t.Errorf("memberOf must include the parent group: %v", a["memberOf"])
	}
	// (uid=a*) and (uid=*b) prefix/suffix
	if err := writeMessageRaw(conn, searchRequest("ou=users,dc=example,dc=com", 1, sub("uid", encodeElement(0x80, []byte("a"))), 0, "")); err != nil {
		t.Fatal(err)
	}
	if dns, _, _, _ = readSearch(t, r); len(dns) != 1 {
		t.Errorf("prefix: %v", dns)
	}
	if err := writeMessageRaw(conn, searchRequest("ou=users,dc=example,dc=com", 1, sub("uid", encodeElement(0x82, []byte("b"))), 0, "")); err != nil {
		t.Fatal(err)
	}
	if dns, _, _, _ = readSearch(t, r); len(dns) != 1 || !strings.HasPrefix(dns[0], "uid=bob") {
		t.Errorf("suffix: %v", dns)
	}

	// standard mode does not leak AD attributes
	conn2, r2 := dial(t, Config{BaseDN: "dc=example,dc=com", AllowAnonymous: true, SearchResultLimit: 100}, directoryBackend{snapshot: snapshot})
	if err := writeMessageRaw(conn2, searchRequest("ou=users,dc=example,dc=com", 1, equality("uid", "alice"), 0, "")); err != nil {
		t.Fatal(err)
	}
	_, e2, _, _ := readSearch(t, r2)
	for _, a := range e2 {
		if _, ok := a["sAMAccountName"]; ok {
			t.Error("standard mode exposes sAMAccountName")
		}
		if _, ok := a["memberOf"]; ok {
			t.Error("standard mode exposes memberOf")
		}
	}
}

func TestBindGroupPolicyAndAnonymousAttributeLimits(t *testing.T) {
	snapshot := domain.DirectorySnapshot{Users: []domain.User{{ID: "u1", Username: "alice", DisplayName: "Alice", Email: "alice@example.com", Active: true}}}
	// alice authenticates fine but is not in the bind group
	conn, r := dial(t, Config{BaseDN: "dc=example,dc=com", BindGroupID: "g-ldap"}, directoryBackend{snapshot: snapshot, allowed: map[string]bool{}})
	bind := func(c net.Conn) []byte {
		body := append(append(encodeElement(0x02, encodeInteger(3)), encodeElement(0x04, []byte("uid=alice,ou=users,dc=example,dc=com"))...), encodeElement(0x80, []byte("secret"))...)
		return encodeElement(0x60, body)
	}
	if err := writeMessage(conn, 1, bind(conn)); err != nil {
		t.Fatal(err)
	}
	if got := bindResult(t, r); got != 49 {
		t.Errorf("a non-member bound: %d", got)
	}
	if err := writeMessage(conn, 2, saslBindRequest("PLAIN", "\x00alice\x00secret")); err != nil {
		t.Fatal(err)
	}
	if got := bindResult(t, r); got != 49 {
		t.Errorf("a non-member bound with SASL PLAIN: %d", got)
	}

	conn2, r2 := dial(t, Config{BaseDN: "dc=example,dc=com", BindGroupID: "g-ldap"}, directoryBackend{snapshot: snapshot, allowed: map[string]bool{"u1": true}})
	if err := writeMessage(conn2, 1, bind(conn2)); err != nil {
		t.Fatal(err)
	}
	if got := bindResult(t, r2); got != 0 {
		t.Errorf("a member could not bind: %d", got)
	}

	// anonymous searches see only the permitted attributes, and cannot probe the hidden ones through filters
	conn3, r3 := dial(t, Config{BaseDN: "dc=example,dc=com", AllowAnonymous: true, AnonAttributes: []string{"uid", "objectclass"}, SearchResultLimit: 100}, directoryBackend{snapshot: snapshot})
	if err := writeMessageRaw(conn3, searchRequest("ou=users,dc=example,dc=com", 1, equality("uid", "alice"), 0, "")); err != nil {
		t.Fatal(err)
	}
	_, entries, _, _ := readSearch(t, r3)
	for _, attrs := range entries {
		if _, leaked := attrs["mail"]; leaked {
			t.Error("mail visible to an anonymous client")
		}
		if _, leaked := attrs["cn"]; leaked {
			t.Error("cn visible to an anonymous client")
		}
		if attrs["uid"][0] != "alice" {
			t.Errorf("uid missing: %v", attrs)
		}
	}
	if err := writeMessageRaw(conn3, searchRequest("ou=users,dc=example,dc=com", 1, equality("mail", "alice@example.com"), 0, "")); err != nil {
		t.Fatal(err)
	}
	if dns, _, _, _ := readSearch(t, r3); len(dns) != 0 {
		t.Errorf("an anonymous filter on a hidden attribute matched: %v", dns)
	}

	// a bound user sees everything
	conn4, r4 := dial(t, Config{BaseDN: "dc=example,dc=com", AnonAttributes: []string{"uid"}, SearchResultLimit: 100}, directoryBackend{snapshot: snapshot, allowed: map[string]bool{"u1": true}})
	if err := writeMessage(conn4, 1, bind(conn4)); err != nil {
		t.Fatal(err)
	}
	bindResult(t, r4)
	if err := writeMessageRaw(conn4, searchRequest("ou=users,dc=example,dc=com", 1, equality("uid", "alice"), 0, "")); err != nil {
		t.Fatal(err)
	}
	_, e4, _, _ := readSearch(t, r4)
	for _, attrs := range e4 {
		if _, ok := attrs["mail"]; !ok {
			t.Error("a bound user lost attributes to the anonymous limit")
		}
	}
}

func (directoryBackend) LoginBlocked(context.Context, string, string) (time.Duration, error) {
	return 0, nil
}
func (directoryBackend) RecordLoginFailure(context.Context, string, string) error { return nil }
