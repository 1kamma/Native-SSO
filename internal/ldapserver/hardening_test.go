package ldapserver

import (
	"bufio"
	"bytes"
	"context"
	"math"
	"nativesso/internal/domain"
	"net"
	"strings"
	"testing"
	"time"
)

// The 14-byte message from the audit: an 8-byte message ID of 0xFF… used to
// decode to -1 and panic the encoder, taking the whole process down.
func TestOversizedMessageIDClosesTheConnectionWithoutPanicking(t *testing.T) {
	serverConnection, client := net.Pipe()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		New(Config{BaseDN: "dc=example,dc=com"}, fakeBackend{}).handleConnection(serverConnection)
	}()
	if _, err := client.Write([]byte{0x30, 0x0c, 0x02, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x50, 0x00}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("connection not closed")
	}
}

func TestEncodeIntegerRoundTripsAndIsSafeForAnyValue(t *testing.T) {
	for _, v := range []int{0, 1, 127, 128, 255, 256, 65535, math.MaxInt32, -1, -2, -128, -129, -65536, math.MinInt32} {
		if got := decodeInteger(encodeInteger(v)); got != v {
			t.Errorf("%d round-trips to %d (%x)", v, got, encodeInteger(v))
		}
	}
	// must not panic for values a 4-byte decoder can never produce
	for _, v := range []int{math.MaxInt64, math.MinInt64, -1 << 40} {
		_ = encodeInteger(v)
	}
	if decodeInteger(make([]byte, 9)) != -1 || decodeInteger(nil) != -1 {
		t.Error("malformed integers must decode as invalid")
	}
}

// LD-4: matching stops when the search's time limit has passed.
func TestSendEntriesStopsAfterTheDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	entries := directoryEntry{"uid=a": attributes{"uid": {"a"}}, "uid=b": attributes{"uid": {"b"}}}
	filter, err := parseFilter(element{tag: 0x87, value: []byte("uid")})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = sendEntries(ctx, &out, 1, entries, filter, nil, 0); err == nil {
		t.Fatal("an expired search kept matching")
	}
	if out.Len() != 0 {
		t.Fatal("entries were sent after the deadline")
	}
}

func TestFilterLimits(t *testing.T) {
	present := encodeElement(0x87, []byte("uid"))
	// a wide AND of (uid=*)
	wide := func(n int) element {
		var body []byte
		for i := 0; i < n; i++ {
			body = append(body, present...)
		}
		return element{tag: 0xa0, value: body}
	}
	if _, err := parseFilter(wide(100)); err != nil {
		t.Errorf("a reasonable filter was refused: %v", err)
	}
	if _, err := parseFilter(wide(maxFilterNodes + 1)); err == nil {
		t.Error("too many nodes accepted")
	}
	big := element{tag: 0xa3, value: append(encodeElement(0x04, []byte("uid")), encodeElement(0x04, []byte(strings.Repeat("a", maxFilterBytes)))...)}
	if _, err := parseFilter(big); err == nil {
		t.Error("an oversized filter was accepted")
	}
	deep := present
	for i := 0; i < maxFilterDepth+2; i++ {
		deep = encodeElement(0xa2, deep)
	}
	if _, err := parseFilter(element{tag: deep[0], value: deep[2:]}); err == nil {
		t.Error("a too deep filter was accepted")
	}
	node, err := parseFilter(element{tag: 0xa0, value: append(encodeElement(0xa3, append(encodeElement(0x04, []byte("uid")), encodeElement(0x04, []byte("ALICE"))...)), present...)})
	if err != nil || !node.match(attributes{"uid": {"alice"}}) || node.match(attributes{"cn": {"x"}}) {
		t.Errorf("matching: %v", err)
	}
}

func TestSearchLimitsApplyToNegativeSizeLimitAndAnonymousBinds(t *testing.T) {
	var users []domain.User
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		users = append(users, domain.User{ID: n, Username: n, Active: true})
	}
	s := New(Config{BaseDN: "dc=example,dc=com", SearchResultLimit: 2}, directoryBackend{snapshot: domain.DirectorySnapshot{Users: users}})
	serverConnection, client := net.Pipe()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	go s.handleConnection(serverConnection)
	r := bufio.NewReader(client)
	// sizeLimit 0xFFFFFFFF (-1) must not lift the server limit
	req := searchRequest("dc=example,dc=com", 2, encodeElement(0x87, []byte("objectClass")), 0, "")
	req = []byte(strings.Replace(string(req), string(encodeElement(0x02, encodeInteger(0))), string(encodeElement(0x02, []byte{0xff, 0xff, 0xff, 0xff})), 1))
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	entries := 0
	for {
		el, err := readElement(r)
		if err != nil {
			t.Fatal(err)
		}
		parts, _ := children(el.value)
		if parts[1].tag == 0x64 {
			entries++
			continue
		}
		break
	}
	if entries > 2 {
		t.Errorf("a negative size limit bypassed the server limit: %d entries", entries)
	}
	client.Close()
}

func TestClientKeyGroupsIPv6ByPrefix(t *testing.T) {
	if clientKey("[2001:db8:1:2:aaaa::1]:5") != clientKey("[2001:db8:1:2:bbbb::9]:6") {
		t.Error("addresses of one /64 must share a key")
	}
	if clientKey("[2001:db8:1:3::1]:5") == clientKey("[2001:db8:1:2::1]:5") {
		t.Error("different /64s must differ")
	}
	if clientKey("192.0.2.7:99") != "192.0.2.7" {
		t.Error("IPv4 is keyed by address")
	}
}

func TestSearchFailsForADisabledBoundUser(t *testing.T) {
	backend := directoryBackend{snapshot: domain.DirectorySnapshot{Users: []domain.User{{ID: "u1", Username: "alice", Active: false}}}}
	s := New(Config{BaseDN: "dc=example,dc=com"}, backend)
	request := searchRequest("dc=example,dc=com", 2, encodeElement(0x87, []byte("uid")), 0, "")
	message, _ := readElement(bufio.NewReader(bytes.NewReader(request)))
	parts, _ := children(message.value)
	var out bytes.Buffer
	if err := s.search(t.Context(), &out, 9, parts[1], nil, "u1", ""); err != nil {
		t.Fatal(err)
	}
	reply, _ := readElement(bufio.NewReader(&out))
	fields, _ := children(reply.value)
	result, _ := children(fields[1].value)
	if decodeInteger(result[0].value) != 50 {
		t.Errorf("a disabled bound user can still search: %d", decodeInteger(result[0].value))
	}
}

// R-2: an application server doing search-then-bind for many users is not throttled, a flood still is, and the
// refusal is "busy", not "invalid credentials".
func TestBindLimitIsGenerousButBounded(t *testing.T) {
	s := New(Config{BaseDN: "dc=example,dc=com"}, fakeBackend{})
	for i := 0; i < 150; i++ { // 75 logins at two binds each, back to back
		if !s.bindAllowed(context.Background(), "192.0.2.5:1000") {
			t.Fatalf("bind %d was refused", i)
		}
	}
	// the sustained rate is modest: a flood of 1,000 more binds is almost entirely refused
	allowed := 0
	for i := 0; i < 1000; i++ {
		if s.bindAllowed(context.Background(), "192.0.2.5:1000") {
			allowed++
		}
	}
	if allowed > 20 {
		t.Errorf("a flood of binds was mostly allowed: %d of 1000", allowed)
	}
	if !s.bindAllowed(context.Background(), "192.0.2.6:1") {
		t.Error("another client was refused")
	}
	if _, _, code := s.bind(context.Background(), element{value: append(encodeElement(0x02, encodeInteger(3)), append(encodeElement(0x04, []byte("uid=alice,ou=users,dc=example,dc=com")), encodeElement(0x80, []byte("secret"))...)...)}, "192.0.2.5:1000", false); code != 51 {
		t.Errorf("a throttled bind answered %d, want 51", code)
	}
}
