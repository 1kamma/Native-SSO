package radiussource

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"

	"nativesso/internal/debugtrace"
	"nativesso/internal/domain"
)

type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) DebugActive(category, subject string) bool {
	return category == "source" && subject == "src-1"
}
func (r *recorder) DebugRecord(category, subject, event, outcome, detail string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event+"|"+outcome+"|"+detail)
}
func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.events, "\n----\n")
}

// fakeServer answers one request with the given code, signed with secret.
func fakeServer(t *testing.T, secret string, code byte) string {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buffer := make([]byte, 4096)
		length, remote, readErr := server.ReadFrom(buffer)
		if readErr != nil || length < 20 {
			return
		}
		request := buffer[:length]
		message := []byte("welcome")
		response := make([]byte, 20)
		response[0], response[1] = code, request[1]
		copy(response[4:20], request[4:20])
		response = append(response, 18, byte(2+len(message)))
		response = append(response, message...)
		response = append(response, 80, 18)
		response = append(response, make([]byte, 16)...)
		binary.BigEndian.PutUint16(response[2:4], uint16(len(response)))
		mac := hmac.New(md5.New, []byte(secret))
		mac.Write(response)
		copy(response[len(response)-16:], mac.Sum(nil))
		digest := md5.Sum(append(append([]byte(nil), response...), []byte(secret)...))
		copy(response[4:20], digest[:])
		_, _ = server.WriteTo(response, remote)
	}()
	return server.LocalAddr().String()
}

func tracedRADIUS(address, secret string) domain.RADIUSSource {
	return domain.RADIUSSource{ID: "src-1", Server: address, Secret: secret, TimeoutSecs: 1}
}

func TestTraceShowsTheRequestAndTheResponseAttributes(t *testing.T) {
	sink := &recorder{}
	debugtrace.Install(sink)
	t.Cleanup(func() { debugtrace.Install(nil) })
	secret := "a-long-shared-secret"
	if err := Authenticate(tracedRADIUS(fakeServer(t, secret, Accept), secret), "alice", "PASSWORD-OF-ALICE"); err != nil {
		t.Fatal(err)
	}
	trace := sink.all()
	for _, want := range []string{"RADIUS Access-Request for alice|Access-Accept", "User-Name: alice", "User-Password: [redacted]", "code 2 (Access-Accept)", "the Response Authenticator is valid", "attribute 18 (Reply-Message): welcome", "attribute 80 (Message-Authenticator)"} {
		if !strings.Contains(trace, want) {
			t.Errorf("the trace lacks %q:\n%s", want, trace)
		}
	}
	for _, secretValue := range []string{"PASSWORD-OF-ALICE", secret} {
		if strings.Contains(trace, secretValue) {
			t.Errorf("%q is in the trace", secretValue)
		}
	}
}

// A wrong shared secret shows as an invalid Response Authenticator, and the trace says so.
func TestTraceNamesAWrongSharedSecret(t *testing.T) {
	sink := &recorder{}
	debugtrace.Install(sink)
	t.Cleanup(func() { debugtrace.Install(nil) })
	address := fakeServer(t, "the-servers-own-secret", Accept)
	if err := Authenticate(tracedRADIUS(address, "not-the-servers-secret"), "alice", "pw"); err == nil {
		t.Fatal("a response signed with another secret was accepted")
	}
	if trace := sink.all(); !strings.Contains(trace, "did not validate") || !strings.Contains(trace, "shared secret") {
		t.Errorf("trace:\n%s", trace)
	}
}

// No answer at all is explained, since UDP gives no other sign.
func TestTraceExplainsNoAnswer(t *testing.T) {
	sink := &recorder{}
	debugtrace.Install(sink)
	t.Cleanup(func() { debugtrace.Install(nil) })
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	if err = Authenticate(tracedRADIUS(silent.LocalAddr().String(), "a-long-shared-secret"), "alice", "pw"); err == nil {
		t.Fatal("expected a timeout")
	}
	if trace := sink.all(); !strings.Contains(trace, "No answer after") || !strings.Contains(trace, "firewall") {
		t.Errorf("trace:\n%s", trace)
	}
}
