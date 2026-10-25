package radiusserver

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"nativesso/internal/domain"
)

type Backend interface {
	Authenticate(context.Context, string, string) (domain.User, error)
	Audit(context.Context, string, string, string, map[string]any) error
}

type Config struct { ListenAddress, Secret, AllowedNetwork string }
type Server struct { config Config; backend Backend; network *net.IPNet; connection net.PacketConn }

func New(config Config, backend Backend) (*Server, error) {
	if len(config.Secret) < 16 { return nil, fmt.Errorf("NATIVESSO_RADIUS_SECRET must contain at least 16 characters") }
	_, network, err := net.ParseCIDR(config.AllowedNetwork)
	if err != nil { return nil, fmt.Errorf("invalid NATIVESSO_RADIUS_ALLOWED_NETWORK: %w", err) }
	return &Server{config: config, backend: backend, network: network}, nil
}

func (s *Server) ListenAndServe() error {
	connection, err := net.ListenPacket("udp", s.config.ListenAddress)
	if err != nil { return err }
	s.connection = connection
	buffer := make([]byte, 4096)
	for {
		length, remote, readErr := connection.ReadFrom(buffer)
		if readErr != nil { if errors.Is(readErr, net.ErrClosed) { return nil }; return readErr }
		packet := append([]byte(nil), buffer[:length]...)
		go s.handle(packet, remote)
	}
}

func (s *Server) Shutdown() error { if s.connection == nil { return nil }; return s.connection.Close() }

func (s *Server) handle(packet []byte, remote net.Addr) {
	ip := remoteIP(remote)
	if ip == nil || !s.network.Contains(ip) { slog.Warn("RADIUS packet outside allowed network", "remote", remote.String()); return }
	request, err := parsePacket(packet)
	if err != nil { slog.Debug("invalid RADIUS packet", "remote", remote.String(), "error", err); return }
	secret := []byte(s.config.Secret)
	if request.messageAuthenticator != nil && !validMessageAuthenticator(packet, secret, request.messageAuthenticatorOffset, request.messageAuthenticator) { return }
	switch request.code {
	case 1:
		s.handleAccessRequest(request, remote, secret)
	case 4:
		if !validAccountingRequest(packet, secret) { return }
		_ = s.backend.Audit(context.Background(), "", "radius.accounting", remote.String(), map[string]any{"username": request.username})
		s.writeResponse(request, remote, 5, nil, secret)
	}
}

func (s *Server) handleAccessRequest(request radiusPacket, remote net.Addr, secret []byte) {
	if request.username == "" || len(request.encryptedPassword) == 0 {
		s.writeResponse(request, remote, 3, nil, secret)
		return
	}
	password, err := decryptUserPassword(request.encryptedPassword, secret, request.authenticator[:])
	if err != nil { s.writeResponse(request, remote, 3, nil, secret); return }
	user, err := s.backend.Authenticate(context.Background(), request.username, password)
	if err != nil {
		_ = s.backend.Audit(context.Background(), "", "radius.access_rejected", remote.String(), map[string]any{"username": request.username})
		s.writeResponse(request, remote, 3, nil, secret)
		return
	}
	_ = s.backend.Audit(context.Background(), user.ID, "radius.access_accepted", remote.String(), map[string]any{})
	s.writeResponse(request, remote, 2, nil, secret)
}

func (s *Server) writeResponse(request radiusPacket, remote net.Addr, code byte, attributes []byte, secret []byte) {
	length := 20 + len(attributes)
	response := make([]byte, length)
	response[0], response[1] = code, request.identifier
	binary.BigEndian.PutUint16(response[2:4], uint16(length))
	copy(response[4:20], request.authenticator[:])
	copy(response[20:], attributes)
	digestInput := append(append([]byte(nil), response...), secret...)
	digest := md5.Sum(digestInput)
	copy(response[4:20], digest[:])
	if _, err := s.connection.WriteTo(response, remote); err != nil { slog.Debug("RADIUS response failed", "error", err) }
}

type radiusPacket struct {
	code byte
	identifier byte
	authenticator [16]byte
	username string
	encryptedPassword []byte
	messageAuthenticator []byte
	messageAuthenticatorOffset int
}

func parsePacket(packet []byte) (radiusPacket, error) {
	if len(packet) < 20 { return radiusPacket{}, fmt.Errorf("packet is too short") }
	length := int(binary.BigEndian.Uint16(packet[2:4]))
	if length != len(packet) || length > 4096 { return radiusPacket{}, fmt.Errorf("invalid packet length") }
	request := radiusPacket{code: packet[0], identifier: packet[1]}
	copy(request.authenticator[:], packet[4:20])
	for offset := 20; offset < length; {
		if offset+2 > length { return radiusPacket{}, fmt.Errorf("truncated attribute") }
		attributeLength := int(packet[offset+1])
		if attributeLength < 2 || offset+attributeLength > length { return radiusPacket{}, fmt.Errorf("invalid attribute length") }
		value := packet[offset+2:offset+attributeLength]
		switch packet[offset] {
		case 1: request.username = string(value)
		case 2: request.encryptedPassword = append([]byte(nil), value...)
		case 80:
			if len(value) != 16 { return radiusPacket{}, fmt.Errorf("invalid Message-Authenticator") }
			request.messageAuthenticator = append([]byte(nil), value...)
			request.messageAuthenticatorOffset = offset + 2
		}
		offset += attributeLength
	}
	return request, nil
}

func decryptUserPassword(encrypted, secret, authenticator []byte) (string, error) {
	if len(encrypted) == 0 || len(encrypted)%16 != 0 || len(authenticator) != 16 { return "", fmt.Errorf("invalid encrypted password") }
	plain := make([]byte, len(encrypted))
	previous := authenticator
	for offset := 0; offset < len(encrypted); offset += 16 {
		input := append(append([]byte(nil), secret...), previous...)
		digest := md5.Sum(input)
		for index := 0; index < 16; index++ { plain[offset+index] = encrypted[offset+index] ^ digest[index] }
		previous = encrypted[offset:offset+16]
	}
	return strings.TrimRight(string(plain), "\x00"), nil
}

func validMessageAuthenticator(packet, secret []byte, offset int, expected []byte) bool {
	copyPacket := append([]byte(nil), packet...)
	for index := 0; index < 16; index++ { copyPacket[offset+index] = 0 }
	mac := hmac.New(md5.New, secret); _, _ = mac.Write(copyPacket)
	return subtle.ConstantTimeCompare(mac.Sum(nil), expected) == 1
}

func validAccountingRequest(packet, secret []byte) bool {
	if len(packet) < 20 { return false }
	expected := append([]byte(nil), packet[4:20]...)
	copyPacket := append([]byte(nil), packet...)
	for index := 4; index < 20; index++ { copyPacket[index] = 0 }
	digest := md5.Sum(append(copyPacket, secret...))
	return subtle.ConstantTimeCompare(digest[:], expected) == 1
}

func remoteIP(address net.Addr) net.IP {
	if udp, ok := address.(*net.UDPAddr); ok { return udp.IP }
	host, _, err := net.SplitHostPort(address.String()); if err != nil { return nil }; return net.ParseIP(host)
}

