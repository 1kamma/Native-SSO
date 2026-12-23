package httpserver

import (
	"context"
	"crypto/md5"
 "crypto/hmac"
	"encoding/binary"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"nativesso/internal/domain"
)

const challengeSecret = "an-external-radius-secret"

// fakeExternalRADIUS answers like a token server: password "pw" is followed by a challenge,
// and the answer "123456" with the right State is accepted. Anything else is rejected.
type fakeExternalRADIUS struct {
	mu     sync.Mutex
	states map[string]bool
	seen   []string // usernames
}

func startExternalRADIUS(t *testing.T) (*fakeExternalRADIUS, string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	t.Cleanup(func() { conn.Close() })
	f := &fakeExternalRADIUS{states: map[string]bool{}}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, remote, err := conn.ReadFrom(buf)
			if err != nil { return }
			f.handle(conn, append([]byte(nil), buf[:n]...), remote)
		}
	}()
	return f, conn.LocalAddr().String()
}

func decrypt(enc, secret, auth []byte) string {
	plain := make([]byte, len(enc))
	prev := auth
	for off := 0; off < len(enc); off += 16 {
		d := md5.Sum(append(append([]byte{}, secret...), prev...))
		for i := 0; i < 16; i++ { plain[off+i] = enc[off+i] ^ d[i] }
		prev = enc[off : off+16]
	}
	return strings.TrimRight(string(plain), "\x00")
}

func (f *fakeExternalRADIUS) handle(conn net.PacketConn, req []byte, remote net.Addr) {
	var user, pass string
	var state []byte
	for off := 20; off+2 <= len(req); {
		l := int(req[off+1])
		v := req[off+2 : off+l]
		switch req[off] {
		case 1: user = string(v)
		case 2: pass = decrypt(v, []byte(challengeSecret), req[4:20])
		case 24: state = v
		}
		off += l
	}
	f.mu.Lock()
	f.seen = append(f.seen, user)
	code := byte(3)
	var attrs []byte
	switch {
	case len(state) == 0 && pass == "pw":
		code = 11
		st := "st-" + string(rune('a'+len(f.states)))
		f.states[st] = true
		msg := "Enter token \x07code\n"
		attrs = append(append([]byte{18, byte(len(msg) + 2)}, msg...), append([]byte{24, byte(len(st) + 2)}, st...)...)
	case len(state) > 0 && f.states[string(state)] && pass == "123456":
		delete(f.states, string(state))
		code = 2
	}
	f.mu.Unlock()
	resp := make([]byte, 20, 20+len(attrs))
	resp[0], resp[1] = code, req[1]
	resp = append(resp, attrs...)
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(resp)))
	copy(resp[4:20], req[4:20])
	resp=append(resp,80,18);resp=append(resp,make([]byte,16)...)
 binary.BigEndian.PutUint16(resp[2:4],uint16(len(resp)))
 mac:=hmac.New(md5.New,[]byte(challengeSecret));mac.Write(resp);copy(resp[len(resp)-16:],mac.Sum(nil))
 d := md5.Sum(append(append([]byte{}, resp...), []byte(challengeSecret)...))
	copy(resp[4:20], d[:])
	conn.WriteTo(resp, remote)
}

func TestExternalRADIUSChallengeLogin(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	_, addr := startExternalRADIUS(t)
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if _, err := f.db.CreateRADIUSSource(ctx, admin.ID, domain.RADIUSSource{Name: "Token server", Server: addr, Secret: challengeSecret, TimeoutSecs: 2, JITProvision: true, Active: true}, ""); err != nil { t.Fatal(err) }

	login := func(user, pass string) (*http.Response, string) {
		_, pg := f.page("/login")
		return f.postForm("/login", url.Values{"csrf": {f.hidden(pg, "csrf")}, "username": {user}, "password": {pass}}, false)
	}
	answer := func(csrfPage, code string) (*http.Response, string) {
		return f.postForm("/login/challenge", url.Values{"csrf": {f.hidden(csrfPage, "csrf")}, "answer": {code}}, false)
	}

	// wrong password never reaches the challenge
	if resp, _ := login("rita", "nope"); resp.StatusCode != http.StatusOK { t.Errorf("bad password: %d", resp.StatusCode) }
	if _, err := f.db.UserByUsername(ctx, "rita"); err == nil { t.Fatal("an account was created before the second factor") }

	// password ok -> challenge page showing the sanitized server message
	resp, page := login("rita", "pw")
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Enter token code") || strings.Contains(page, "\x07") { t.Fatalf("challenge page: %d\n%s", resp.StatusCode, page) }
	if _, err := f.db.UserByUsername(ctx, "rita"); err == nil { t.Fatal("an account was created before the challenge was answered") }

	// a wrong answer fails and spends the challenge
	if resp, body := answer(page, "000000"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "Verification failed") { t.Errorf("wrong answer: %d", resp.StatusCode) }
	if _, err := f.db.UserByUsername(ctx, "rita"); err == nil { t.Error("a wrong answer created an account") }
	if resp, _ := answer(page, "123456"); resp.Header.Get("Location") != "/login" { t.Errorf("a spent challenge accepted a later answer: %d %q", resp.StatusCode, resp.Header.Get("Location")) }
	if _, err := f.db.UserByUsername(ctx, "rita"); err == nil { t.Error("a spent challenge created an account") }

	// forged CSRF is refused
	_, page = login("rita", "pw")
	if resp, _ := f.postForm("/login/challenge", url.Values{"csrf": {"forged"}, "answer": {"123456"}}, false); resp.StatusCode != http.StatusBadRequest { t.Errorf("forged CSRF: %d", resp.StatusCode) }

	// full success: the account is provisioned only now and the user is signed in
	_, page = login("rita", "pw")
	resp, _ = answer(page, "123456")
	if resp.StatusCode != http.StatusSeeOther { t.Fatalf("correct answer: %d", resp.StatusCode) }
	rita, err := f.db.UserByUsername(ctx, "rita")
	if err != nil || !rita.Active { t.Fatalf("provisioned user: %#v %v", rita, err) }
	if r, _ := f.page("/account/security"); r.StatusCode != http.StatusOK { t.Error("not signed in after the challenge") }

	// non-interactive callers cannot answer a challenge, so they fail closed
	if _, err = f.db.Authenticate(ctx, "rita", "pw"); err == nil { t.Error("a challenge-protected user authenticated without answering it (e.g. via LDAP bind)") }

	// an expired/unknown token is refused
	if _, _, _, err = f.db.ContinueRADIUSChallenge(ctx, "made-up-token", "123456"); err == nil { t.Error("a made-up token was accepted") }
}
