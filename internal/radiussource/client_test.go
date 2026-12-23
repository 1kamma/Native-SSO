package radiussource

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"nativesso/internal/domain"
)

func TestValidateSource(t *testing.T) {
	source := domain.RADIUSSource{Server: "radius.example.com:1812", Secret: "a-long-shared-secret", TimeoutSecs: 5}
	if err := Validate(source); err != nil {
		t.Fatal(err)
	}
	source.Secret = "short"
	if err := Validate(source); err == nil {
		t.Fatal("accepted short secret")
	}
}

func TestAuthenticateAccept(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	secret := []byte("a-long-shared-secret")
	done := make(chan error, 1)
	go func() {
		buffer := make([]byte, 4096)
		length, remote, readErr := server.ReadFrom(buffer)
		if readErr != nil {
			done <- readErr
			return
		}
		request := buffer[:length]
		if len(request) < 20 || request[0] != 1 {
			done <- fmt.Errorf("invalid request")
			return
		}
		response := make([]byte, 20)
		response[0], response[1] = 2, request[1]
		binary.BigEndian.PutUint16(response[2:4], 20)
		copy(response[4:20], request[4:20])
		response = append(response, 80, 18)
		response = append(response, make([]byte, 16)...)
		binary.BigEndian.PutUint16(response[2:4], uint16(len(response)))
		mac := hmac.New(md5.New, secret)
		mac.Write(response)
		copy(response[len(response)-16:], mac.Sum(nil))
		digest := md5.Sum(append(append([]byte(nil), response...), secret...))
		copy(response[4:20], digest[:])
		_, writeErr := server.WriteTo(response, remote)
		done <- writeErr
	}()
	source := domain.RADIUSSource{Server: server.LocalAddr().String(), Secret: string(secret), TimeoutSecs: 2}
	if err = Authenticate(source, "alice", "correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestResponseAuthenticator(t *testing.T) {
	secret := []byte("a-long-shared-secret")
	var request [16]byte
	copy(request[:], []byte("0123456789abcdef"))
	packet := make([]byte, 20)
	packet[0], packet[1] = 2, 9
	binary.BigEndian.PutUint16(packet[2:4], 20)
	copy(packet[4:20], request[:])
	packet = append(packet, 80, 18)
	packet = append(packet, make([]byte, 16)...)
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	mac := hmac.New(md5.New, secret)
	mac.Write(packet)
	copy(packet[len(packet)-16:], mac.Sum(nil))
	digest := md5.Sum(append(append([]byte(nil), packet...), secret...))
	copy(packet[4:20], digest[:])
	if err := validateResponse(packet, 9, request, secret); err != nil {
		t.Fatal(err)
	}
	packet[4] ^= 1
	if err := validateResponse(packet, 9, request, secret); err == nil {
		t.Fatal("accepted invalid authenticator")
	}
}

func TestExchangeChallengeAndStateEcho(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	secret := []byte("a-long-shared-secret")
	gotState := make(chan []byte, 2)
	reply := func(req []byte, code byte, attrs []byte) []byte {
		r := make([]byte, 20, 20+len(attrs))
		r[0], r[1] = code, req[1]
		r = append(r, attrs...)
		binary.BigEndian.PutUint16(r[2:4], uint16(len(r)))
		copy(r[4:20], req[4:20])
		r = append(r, 80, 18)
		r = append(r, make([]byte, 16)...)
		binary.BigEndian.PutUint16(r[2:4], uint16(len(r)))
		mac := hmac.New(md5.New, secret)
		mac.Write(r)
		copy(r[len(r)-16:], mac.Sum(nil))
		d := md5.Sum(append(append([]byte{}, r...), secret...))
		copy(r[4:20], d[:])
		return r
	}
	go func() {
		buf := make([]byte, 4096)
		for i := 0; i < 3; i++ {
			n, remote, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			var state []byte
			for off := 20; off+2 <= n; {
				l := int(req[off+1])
				if req[off] == 24 {
					state = req[off+2 : off+l]
				}
				off += l
			}
			gotState <- state
			switch i {
			case 0:
				server.WriteTo(reply(req, 11, append([]byte{18, 9, 'C', 'o', 'd', 'e', '\x00', '!', '?'}, 24, 4, 'x', 'y')), remote)
			case 1:
				server.WriteTo(reply(req, 11, []byte{18, 5, 'h', 'i', '!'}), remote) // challenge without State is invalid
			default:
				server.WriteTo(reply(req, 2, nil), remote)
			}
		}
	}()
	source := domain.RADIUSSource{Server: server.LocalAddr().String(), Secret: string(secret), TimeoutSecs: 2}
	out, err := Exchange(source, "alice", "pw", nil)
	if err != nil || out.Code != Challenge || string(out.State) != "xy" || out.Message != "Code!?" {
		t.Fatalf("challenge: %#v %v", out, err)
	}
	if s := <-gotState; len(s) != 0 {
		t.Errorf("the first request carried a State: %q", s)
	}
	if _, err = Exchange(source, "alice", "123456", out.State); err == nil || !strings.Contains(err.Error(), "State") {
		t.Errorf("a challenge without State must be refused: %v", err)
	}
	if s := <-gotState; string(s) != "xy" {
		t.Errorf("the follow-up did not echo State: %q", s)
	}
	if err = Authenticate(source, "alice", "pw"); err != nil {
		t.Errorf("the third response is an Accept: %v", err)
	}
}

func TestAuthenticateReportsChallengeAsTypedError(t *testing.T) {
	var target *ChallengeError
	if err := error(&ChallengeError{Outcome{Code: Challenge, State: []byte("s")}}); !errors.As(err, &target) || target.Code != Challenge {
		t.Error("ChallengeError does not unwrap")
	}
}

func TestResponseRequiresMessageAuthenticator(t *testing.T) {
	key := []byte("fixture-secret-01")
	for _, attrs := range [][]byte{nil, append([]byte{80, 18}, make([]byte, 16)...), {80, 3, 1}} {
		p := append(make([]byte, 20), attrs...)
		p[0] = 2
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		digest := md5.Sum(append(p, key...))
		copy(p[4:20], digest[:])
		if validateResponse(p, 0, [16]byte{}, key) == nil {
			t.Fatal("missing or invalid message authenticator accepted")
		}
	}
}
