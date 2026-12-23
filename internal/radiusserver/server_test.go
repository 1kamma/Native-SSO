package radiusserver

import (
	"crypto/md5"
	"net"
	"testing"
)

func TestPAPPasswordDecryption(t *testing.T) {
	secret := []byte("a-long-radius-shared-secret")
	authenticator := []byte("0123456789abcdef")
	plain := append([]byte("correct horse"), make([]byte, 3)...)
	digest := md5.Sum(append(append([]byte(nil), secret...), authenticator...))
	encrypted := make([]byte, 16)
	for index := range encrypted {
		encrypted[index] = plain[index] ^ digest[index]
	}
	password, err := decryptUserPassword(encrypted, secret, authenticator)
	if err != nil || password != "correct horse" {
		t.Fatalf("password %q: %v", password, err)
	}
}

func TestParseAccessRequest(t *testing.T) {
	packet := make([]byte, 20)
	packet[0], packet[1] = 1, 7
	copy(packet[4:20], []byte("0123456789abcdef"))
	packet = append(packet, 1, 7, 'a', 'l', 'i', 'c', 'e')
	packet[2], packet[3] = byte(len(packet)>>8), byte(len(packet))
	parsed, err := parsePacket(packet)
	if err != nil || parsed.code != 1 || parsed.identifier != 7 || parsed.username != "alice" {
		t.Fatalf("packet %#v: %v", parsed, err)
	}
}

func TestRejectsShortSharedSecret(t *testing.T) {
	if _, err := New(Config{Secret: "short", AllowedNetwork: "127.0.0.0/8"}, nil); err == nil {
		t.Fatal("accepted a short secret")
	}
}

func TestMostSpecificClientNetworkWins(t *testing.T) {
	server, err := New(Config{Clients: []Client{
		{Name: "site", Network: "192.0.2.0/24", Secret: "site-secret-long-enough", AllowPAP: true},
		{Name: "switch", Network: "192.0.2.10/32", Secret: "switch-secret-long-enough", AllowPAP: true},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := server.clientForIP(net.ParseIP("192.0.2.10"))
	if client == nil || client.Name != "switch" {
		t.Fatalf("unexpected client %#v", client)
	}
}
