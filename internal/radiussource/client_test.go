package radiussource

import (
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"net"
	"testing"

	"nativesso/internal/domain"
)

func TestValidateSource(t *testing.T) {
	source := domain.RADIUSSource{Server: "radius.example.com:1812", Secret: "a-long-shared-secret", TimeoutSecs: 5}
	if err := Validate(source); err != nil { t.Fatal(err) }
	source.Secret = "short"; if err := Validate(source); err == nil { t.Fatal("accepted short secret") }
}

func TestAuthenticateAccept(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0"); if err != nil { t.Fatal(err) }; defer server.Close()
	secret := []byte("a-long-shared-secret")
	done := make(chan error, 1)
	go func() {
		buffer := make([]byte, 4096); length, remote, readErr := server.ReadFrom(buffer); if readErr != nil { done <- readErr; return }
		request := buffer[:length]; if len(request) < 20 || request[0] != 1 { done <- fmt.Errorf("invalid request"); return }
		response := make([]byte, 20); response[0], response[1] = 2, request[1]; binary.BigEndian.PutUint16(response[2:4], 20); copy(response[4:20], request[4:20])
		digest := md5.Sum(append(append([]byte(nil), response...), secret...)); copy(response[4:20], digest[:]); _, writeErr := server.WriteTo(response, remote); done <- writeErr
	}()
	source := domain.RADIUSSource{Server: server.LocalAddr().String(), Secret: string(secret), TimeoutSecs: 2}
	if err = Authenticate(source, "alice", "correct horse battery staple"); err != nil { t.Fatal(err) }
	if err = <-done; err != nil { t.Fatal(err) }
}

func TestResponseAuthenticator(t *testing.T) {
	secret := []byte("a-long-shared-secret"); var request [16]byte; copy(request[:], []byte("0123456789abcdef"))
	packet := make([]byte, 20); packet[0], packet[1] = 2, 9; binary.BigEndian.PutUint16(packet[2:4], 20); copy(packet[4:20], request[:])
	digest := md5.Sum(append(append([]byte(nil), packet...), secret...)); copy(packet[4:20], digest[:])
	if err := validateResponse(packet, 9, request, secret); err != nil { t.Fatal(err) }
	packet[4] ^= 1; if err := validateResponse(packet, 9, request, secret); err == nil { t.Fatal("accepted invalid authenticator") }
}
