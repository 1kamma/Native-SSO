package radiussource

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"nativesso/internal/domain"
)

func Validate(source domain.RADIUSSource) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(source.Server))
	if err != nil || host == "" || port == "" { return fmt.Errorf("RADIUS server must contain a host and port") }
	if len(source.Secret) < 16 { return fmt.Errorf("RADIUS shared secret must contain at least 16 characters") }
	if source.TimeoutSecs < 1 || source.TimeoutSecs > 30 { return fmt.Errorf("RADIUS timeout must be between 1 and 30 seconds") }
	return nil
}

func Authenticate(source domain.RADIUSSource, username, password string) error {
	if err := Validate(source); err != nil { return err }
	if strings.TrimSpace(username) == "" || password == "" { return fmt.Errorf("username and password are required") }
	connection, err := net.DialTimeout("udp", source.Server, time.Duration(source.TimeoutSecs)*time.Second)
	if err != nil { return fmt.Errorf("connect to RADIUS server: %w", err) }
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(time.Duration(source.TimeoutSecs) * time.Second))
	packet, identifier, authenticator, err := accessRequest(username, password, []byte(source.Secret))
	if err != nil { return err }
	if _, err = connection.Write(packet); err != nil { return fmt.Errorf("send RADIUS Access-Request: %w", err) }
	buffer := make([]byte, 4096)
	length, err := connection.Read(buffer)
	if err != nil { return fmt.Errorf("receive RADIUS response: %w", err) }
	response := buffer[:length]
	if err = validateResponse(response, identifier, authenticator, []byte(source.Secret)); err != nil { return err }
	switch response[0] {
	case 2: return nil
	case 3: return fmt.Errorf("RADIUS Access-Reject")
	case 11: return fmt.Errorf("RADIUS Access-Challenge is not supported for password login")
	default: return fmt.Errorf("unexpected RADIUS response code %d", response[0])
	}
}

func accessRequest(username, password string, secret []byte) ([]byte, byte, [16]byte, error) {
	if len(username) > 253 { return nil, 0, [16]byte{}, fmt.Errorf("RADIUS username exceeds 253 bytes") }
	if len(password) > 128 { return nil, 0, [16]byte{}, fmt.Errorf("RADIUS PAP password exceeds 128 bytes") }
	var authenticator [16]byte
	if _, err := rand.Read(authenticator[:]); err != nil { return nil, 0, authenticator, err }
	var id [1]byte
	if _, err := rand.Read(id[:]); err != nil { return nil, 0, authenticator, err }
	encrypted := encryptPassword([]byte(password), secret, authenticator[:])
	attributes := append([]byte{1, byte(len(username) + 2)}, []byte(username)...)
	attributes = append(attributes, 2, byte(len(encrypted)+2)); attributes = append(attributes, encrypted...)
	messageOffset := 20 + len(attributes) + 2
	attributes = append(attributes, 80, 18); attributes = append(attributes, make([]byte, 16)...)
	packet := make([]byte, 20+len(attributes)); packet[0], packet[1] = 1, id[0]
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet))); copy(packet[4:20], authenticator[:]); copy(packet[20:], attributes)
	mac := hmac.New(md5.New, secret); _, _ = mac.Write(packet); copy(packet[messageOffset:messageOffset+16], mac.Sum(nil))
	return packet, id[0], authenticator, nil
}

func encryptPassword(password, secret, authenticator []byte) []byte {
	length := ((len(password) + 15) / 16) * 16; if length == 0 { length = 16 }
	plain, encrypted := make([]byte, length), make([]byte, length); copy(plain, password)
	previous := authenticator
	for offset := 0; offset < length; offset += 16 {
		digest := md5.Sum(append(append([]byte(nil), secret...), previous...))
		for index := 0; index < 16; index++ { encrypted[offset+index] = plain[offset+index] ^ digest[index] }
		previous = encrypted[offset:offset+16]
	}
	return encrypted
}

func validateResponse(packet []byte, identifier byte, requestAuthenticator [16]byte, secret []byte) error {
	if len(packet) < 20 || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) { return fmt.Errorf("invalid RADIUS response length") }
	if packet[1] != identifier { return fmt.Errorf("RADIUS response identifier mismatch") }
	expected := append([]byte(nil), packet...); copy(expected[4:20], requestAuthenticator[:]); expected = append(expected, secret...)
	digest := md5.Sum(expected)
	if subtle.ConstantTimeCompare(packet[4:20], digest[:]) != 1 { return fmt.Errorf("invalid RADIUS response authenticator") }
	return nil
}
