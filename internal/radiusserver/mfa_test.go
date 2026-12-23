package radiusserver

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"nativesso/internal/domain"
)

type fakeRadiusBackend struct {
	mu         sync.Mutex
	challenges map[string]string
	accounting []domain.RADIUSAccounting
	blocked    map[string]bool // userID -> not allowed on the client
}

func (b *fakeRadiusBackend) Authenticate(_ context.Context, user, pass string) (domain.User, error) {
	switch {
	case user == "alice" && pass == "secret":
		return domain.User{ID: "u-alice", Username: "alice", Active: true}, nil
	case user == "carol" && pass == "pw":
		return domain.User{ID: "u-carol", Username: "carol", Active: true}, nil
	case user == "dave" && pass == "pw":
		return domain.User{ID: "u-dave", Username: "dave", Active: true}, nil
	}
	return domain.User{}, fmt.Errorf("bad credentials")
}
func (b *fakeRadiusBackend) Audit(context.Context, string, string, string, map[string]any) error {
	return nil
}
func (b *fakeRadiusBackend) MFAStatus(_ context.Context, id string) (domain.MFAStatus, error) {
	return domain.MFAStatus{Enabled: id == "u-carol"}, nil
}
func (b *fakeRadiusBackend) VerifySecondFactor(_ context.Context, id, code string) error {
	if id == "u-carol" && code == "123456" {
		return nil
	}
	return fmt.Errorf("bad code")
}
func (b *fakeRadiusBackend) EvaluateAuthenticationPolicy(_ context.Context, id, _ string) (domain.AuthenticationDecision, error) {
	return domain.AuthenticationDecision{RequireMFA: id == "u-dave"}, nil // dave must use MFA but has none enrolled
}
func (b *fakeRadiusBackend) RADIUSUserAllowed(_ context.Context, _ string, id string) (bool, error) {
	return !b.blocked[id], nil
}
func (b *fakeRadiusBackend) RADIUSReplyAttributes(_ context.Context, _ string, id string) ([]domain.RADIUSReplyAttribute, error) {
	if id == "u-alice" {
		return []domain.RADIUSReplyAttribute{{Name: "Filter-Id", Value: "staff"}, {Name: "Session-Timeout", Value: "3600"}, {Name: "Vendor-Specific", Value: "14988:3:admins"}, {Name: "Bogus", Value: "x"}}, nil
	}
	return nil, nil
}
func (b *fakeRadiusBackend) CreateRADIUSChallenge(_ context.Context, id, client string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.challenges == nil {
		b.challenges = map[string]string{}
	}
	state := fmt.Sprintf("state-%d", len(b.challenges)+1)
	b.challenges[state] = id + "|" + client
	return state, nil
}
func (b *fakeRadiusBackend) ConsumeRADIUSChallenge(_ context.Context, state, client string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.challenges[state]
	if !ok {
		return "", fmt.Errorf("unknown")
	}
	delete(b.challenges, state)
	var id, c string
	fmt.Sscanf(v, "%s", &id)
	for i := range v {
		if v[i] == '|' {
			id, c = v[:i], v[i+1:]
		}
	}
	if c != client {
		return "", fmt.Errorf("wrong client")
	}
	return id, nil
}
func (b *fakeRadiusBackend) RecordRADIUSAccounting(_ context.Context, _ string, r domain.RADIUSAccounting) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.accounting = append(b.accounting, r)
	return nil
}

const testSecret = "a-long-radius-shared-secret"

func startServer(t *testing.T, backend *fakeRadiusBackend) (*net.UDPConn, *Server) {
	t.Helper()
	probe, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := probe.LocalAddr().String()
	probe.Close()
	server, err := New(Config{ListenAddress: addr, Clients: []Client{{Name: "nas", Network: "127.0.0.0/8", Secret: testSecret, AllowPAP: true, AllowAccounting: true}}}, backend)
	if err != nil {
		t.Fatal(err)
	}
	go server.ListenAndServe()
	t.Cleanup(func() { server.Shutdown() })
	var conn *net.UDPConn
	for i := 0; i < 50; i++ {
		remote, _ := net.ResolveUDPAddr("udp", addr)
		c, err := net.DialUDP("udp", nil, remote)
		if err == nil {
			conn = c
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("could not reach the server")
	}
	t.Cleanup(func() { conn.Close() })
	time.Sleep(50 * time.Millisecond)
	return conn, server
}

func encryptPassword(password string, authenticator [16]byte) []byte {
	padded := append([]byte(password), make([]byte, (16-len(password)%16)%16)...)
	out := make([]byte, len(padded))
	prev := authenticator[:]
	for off := 0; off < len(padded); off += 16 {
		digest := md5.Sum(append([]byte(testSecret), prev...))
		for i := 0; i < 16; i++ {
			out[off+i] = padded[off+i] ^ digest[i]
		}
		prev = out[off : off+16]
	}
	return out
}

func accessRequest(id byte, user, password string, state []byte) ([]byte, [16]byte) {
	var auth [16]byte
	rand.Read(auth[:])
	attrs := append([]byte{1, byte(2 + len(user))}, user...)
	enc := encryptPassword(password, auth)
	attrs = append(attrs, append([]byte{2, byte(2 + len(enc))}, enc...)...)
	if state != nil {
		attrs = append(attrs, append([]byte{24, byte(2 + len(state))}, state...)...)
	}
	packet := make([]byte, 20, 20+len(attrs))
	packet[0], packet[1] = 1, id
	copy(packet[4:20], auth[:])
	packet = append(packet, attrs...)
	packet = append(packet, 80, 18)
	packet = append(packet, make([]byte, 16)...)
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	mac := hmac.New(md5.New, []byte(testSecret))
	mac.Write(packet)
	copy(packet[len(packet)-16:], mac.Sum(nil))
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	return packet, auth
}

func exchange(t *testing.T, conn *net.UDPConn, packet []byte, auth [16]byte) (code byte, attrs map[byte][]byte) {
	t.Helper()
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("no response: %v", err)
	}
	resp := buf[:n]
	// verify the Response Authenticator
	check := append(append([]byte{}, resp[:4]...), auth[:]...)
	check = append(append(check, resp[20:]...), []byte(testSecret)...)
	want := md5.Sum(check)
	if packet[0] == 1 && (len(resp) < 38 || resp[20] != 80 || !validMessageAuthenticator(check[:n], []byte(testSecret), 22, resp[22:38])) {
		t.Fatal("bad reply Message-Authenticator")
	}
	if string(want[:]) != string(resp[4:20]) {
		t.Fatal("invalid Response Authenticator")
	}
	attrs = map[byte][]byte{}
	for off := 20; off < n; {
		l := int(resp[off+1])
		attrs[resp[off]] = append(attrs[resp[off]], resp[off+2:off+l]...)
		off += l
	}
	return resp[0], attrs
}

func TestAccessAcceptWithReplyAttributes(t *testing.T) {
	conn, _ := startServer(t, &fakeRadiusBackend{})
	pkt, auth := accessRequest(1, "alice", "secret", nil)
	code, attrs := exchange(t, conn, pkt, auth)
	if code != 2 {
		t.Fatalf("code %d", code)
	}
	if string(attrs[11]) != "staff" || binary.BigEndian.Uint32(attrs[27]) != 3600 {
		t.Errorf("reply attributes: %v", attrs)
	}
	if v := attrs[26]; len(v) < 6 || binary.BigEndian.Uint32(v[:4]) != 14988 || v[4] != 3 || string(v[6:]) != "admins" {
		t.Errorf("vendor-specific: %v", v)
	}
	pkt, auth = accessRequest(2, "alice", "wrong", nil)
	if code, _ = exchange(t, conn, pkt, auth); code != 3 {
		t.Errorf("wrong password: %d", code)
	}
}

func TestAccessChallengeForSecondFactor(t *testing.T) {
	backend := &fakeRadiusBackend{}
	conn, _ := startServer(t, backend)
	pkt, auth := accessRequest(1, "carol", "pw", nil)
	code, attrs := exchange(t, conn, pkt, auth)
	if code != 11 || len(attrs[24]) == 0 || string(attrs[18]) == "" {
		t.Fatalf("expected Access-Challenge with State and Reply-Message: %d %v", code, attrs)
	}
	state := attrs[24]

	// a wrong code is rejected, and that challenge is spent
	pkt, auth = accessRequest(2, "carol", "000000", state)
	if code, _ = exchange(t, conn, pkt, auth); code != 3 {
		t.Fatalf("wrong code: %d", code)
	}
	pkt, auth = accessRequest(3, "carol", "123456", state)
	if code, _ = exchange(t, conn, pkt, auth); code != 3 {
		t.Fatal("a spent challenge accepted the right code afterwards")
	}

	// the full dance
	pkt, auth = accessRequest(4, "carol", "pw", nil)
	_, attrs = exchange(t, conn, pkt, auth)
	pkt, auth = accessRequest(5, "carol", "123456", attrs[24])
	if code, _ = exchange(t, conn, pkt, auth); code != 2 {
		t.Fatalf("correct code: %d", code)
	}
	// a forged State is rejected
	pkt, auth = accessRequest(6, "carol", "123456", []byte("made-up"))
	if code, _ = exchange(t, conn, pkt, auth); code != 3 {
		t.Fatalf("forged state: %d", code)
	}
	// the password alone never gets an MFA user in
	pkt, auth = accessRequest(7, "carol", "pw", nil)
	if code, _ = exchange(t, conn, pkt, auth); code == 2 {
		t.Fatal("MFA bypassed with a password")
	}
}

func TestPolicyRejectsWhenSecondFactorMissingOrNotPermitted(t *testing.T) {
	backend := &fakeRadiusBackend{blocked: map[string]bool{"u-alice": true}}
	conn, _ := startServer(t, backend)
	pkt, auth := accessRequest(1, "dave", "pw", nil)
	if code, _ := exchange(t, conn, pkt, auth); code != 3 {
		t.Errorf("policy requires MFA but none enrolled: %d", code)
	}
	pkt, auth = accessRequest(2, "alice", "secret", nil)
	if code, _ := exchange(t, conn, pkt, auth); code != 3 {
		t.Errorf("a user outside the client's group: %d", code)
	}
}

func TestAccountingRecordsSessions(t *testing.T) {
	backend := &fakeRadiusBackend{}
	conn, _ := startServer(t, backend)
	build := func(status uint32, session string, in, out uint32, cause uint32) []byte {
		attrs := []byte{1, 7, 'a', 'l', 'i', 'c', 'e'}
		u32 := func(code byte, v uint32) {
			attrs = append(attrs, code, 6)
			attrs = binary.BigEndian.AppendUint32(attrs, v)
		}
		u32(40, status)
		attrs = append(attrs, append([]byte{44, byte(2 + len(session))}, session...)...)
		attrs = append(attrs, 4, 6, 192, 0, 2, 1)
		attrs = append(attrs, 8, 6, 10, 0, 0, 9)
		u32(42, in)
		u32(43, out)
		u32(46, 120)
		if cause != 0 {
			u32(49, cause)
		}
		packet := make([]byte, 20)
		packet[0], packet[1] = 4, 9
		packet = append(packet, attrs...)
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		digest := md5.Sum(append(append([]byte{}, packet...), []byte(testSecret)...)) // request authenticator is zero while hashing
		copy(packet[4:20], digest[:])
		return packet
	}
	for _, p := range [][]byte{build(1, "sess-1", 0, 0, 0), build(3, "sess-1", 100, 200, 0), build(2, "sess-1", 150, 250, 1)} {
		conn.Write(p)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 100)
		if n, err := conn.Read(buf); err != nil || buf[0] != 5 {
			t.Fatalf("accounting response: %d %v", n, err)
		}
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.accounting) != 3 {
		t.Fatalf("records: %#v", backend.accounting)
	}
	last := backend.accounting[2]
	if last.Status != "stop" || last.SessionID != "sess-1" || last.InputOctets != 150 || last.OutputOctets != 250 || last.NASIP != "192.0.2.1" || last.FramedIP != "10.0.0.9" || last.TerminateCause != "user-request" || last.SessionTime != 120 {
		t.Errorf("stop record: %#v", last)
	}
}

func TestEncodeReplyAttributeValidation(t *testing.T) {
	for _, bad := range [][2]string{{"Session-Timeout", "soon"}, {"Framed-IP-Address", "not-an-ip"}, {"Filter-Id", ""}, {"Nope", "x"}, {"Vendor-Specific", "14988:3"}, {"Vendor-Specific", "x:3:y"}, {"Filter-Id", string(make([]byte, 300))}} {
		if _, err := EncodeReplyAttribute(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	b, err := EncodeReplyAttribute("Framed-IP-Address", "10.1.2.3")
	if err != nil || len(b) != 6 || b[0] != 8 || b[2] != 10 {
		t.Errorf("framed ip: %v %v", b, err)
	}
}

func (*fakeRadiusBackend) LoginBlocked(context.Context, string, string) (time.Duration, error) {
	return 0, nil
}
func (*fakeRadiusBackend) RecordLoginFailure(context.Context, string, string) error { return nil }

func TestMissingMessageAuthenticatorIsDiscarded(t *testing.T) {
	conn, _ := startServer(t, &fakeRadiusBackend{})
	packet, _ := accessRequest(1, "alice", "secret", nil)
	packet = packet[:len(packet)-18]
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 4096)); err == nil {
		t.Fatal("unsigned request got a reply")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
}
