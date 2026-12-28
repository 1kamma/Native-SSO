package ldapserver

import (
	"testing"

	"nativesso/internal/domain"
)

// LD-15: leaving the bind group stops a bound connection at its next search.
func TestBoundSessionRechecksBindGroup(t *testing.T) {
	snapshot := domain.DirectorySnapshot{Users: []domain.User{{ID: "u1", Username: "alice", DisplayName: "Alice", Email: "alice@example.com", Active: true}}}
	allowed := map[string]bool{"u1": true}
	conn, r := dial(t, Config{BaseDN: "dc=example,dc=com", BindGroupID: "g-ldap", SearchResultLimit: 100}, directoryBackend{snapshot: snapshot, allowed: allowed})
	body := append(append(encodeElement(0x02, encodeInteger(3)), encodeElement(0x04, []byte("uid=alice,ou=users,dc=example,dc=com"))...), encodeElement(0x80, []byte("secret"))...)
	if err := writeMessage(conn, 1, encodeElement(0x60, body)); err != nil {
		t.Fatal(err)
	}
	if got := bindResult(t, r); got != 0 {
		t.Fatalf("bind: %d", got)
	}
	if err := writeMessageRaw(conn, searchRequest("ou=users,dc=example,dc=com", 1, equality("uid", "alice"), 0, "")); err != nil {
		t.Fatal(err)
	}
	if _, entries, _, code := readSearch(t, r); code != 0 || len(entries) == 0 {
		t.Fatalf("member search: code %d, %d entries", code, len(entries))
	}
	delete(allowed, "u1")
	if err := writeMessageRaw(conn, searchRequest("ou=users,dc=example,dc=com", 1, equality("uid", "alice"), 0, "")); err != nil {
		t.Fatal(err)
	}
	if _, entries, _, code := readSearch(t, r); code != 50 || len(entries) != 0 {
		t.Fatalf("a user removed from the bind group still searched: code %d, %d entries", code, len(entries))
	}
}

// LD-15: a password change stops a connection that was bound with the old password at its next search.
func TestBoundSessionEndsOnPasswordChange(t *testing.T) {
	snapshot := domain.DirectorySnapshot{Users: []domain.User{{ID: "u1", Username: "alice", DisplayName: "Alice", Email: "alice@example.com", Active: true}}}
	versions := map[string]string{"u1": "old"}
	conn, r := dial(t, Config{BaseDN: "dc=example,dc=com", SearchResultLimit: 100}, directoryBackend{snapshot: snapshot, allowed: map[string]bool{"u1": true}, versions: versions})
	body := append(append(encodeElement(0x02, encodeInteger(3)), encodeElement(0x04, []byte("uid=alice,ou=users,dc=example,dc=com"))...), encodeElement(0x80, []byte("secret"))...)
	if err := writeMessage(conn, 1, encodeElement(0x60, body)); err != nil {
		t.Fatal(err)
	}
	if got := bindResult(t, r); got != 0 {
		t.Fatalf("bind: %d", got)
	}
	search := func() (int, int) {
		if err := writeMessageRaw(conn, searchRequest("ou=users,dc=example,dc=com", 1, equality("uid", "alice"), 0, "")); err != nil {
			t.Fatal(err)
		}
		_, entries, _, code := readSearch(t, r)
		return code, len(entries)
	}
	if code, n := search(); code != 0 || n == 0 {
		t.Fatalf("search before the change: code %d, %d entries", code, n)
	}
	versions["u1"] = "new"
	if code, n := search(); code != 50 || n != 0 {
		t.Fatalf("a connection bound with the old password still searched: code %d, %d entries", code, n)
	}
}
