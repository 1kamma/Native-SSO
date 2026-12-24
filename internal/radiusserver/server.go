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
	"sync"
	"time"

	"nativesso/internal/clientaddr"
	"nativesso/internal/domain"
	"nativesso/internal/ratelimit"
)

type Backend interface {
	Authenticate(context.Context, string, string) (domain.User, error)
	Audit(context.Context, string, string, string, map[string]any) error
	MFAStatus(context.Context, string) (domain.MFAStatus, error)
	VerifySecondFactor(context.Context, string, string) error
	EvaluateAuthenticationPolicy(context.Context, string, string) (domain.AuthenticationDecision, error)
	RADIUSUserAllowed(ctx context.Context, client, userID string) (bool, error)
	RADIUSReplyAttributes(ctx context.Context, client, userID string) ([]domain.RADIUSReplyAttribute, error)
	CreateRADIUSChallenge(ctx context.Context, userID, client string) (string, error)
	ConsumeRADIUSChallenge(ctx context.Context, state, client string) (string, error)
	RecordRADIUSAccounting(ctx context.Context, client string, record domain.RADIUSAccounting) error
}

type Client struct {
	Name, Network, Secret     string
	AllowPAP, AllowAccounting bool
}
type Config struct {
	ListenAddress          string
	Clients                []Client
	Secret, AllowedNetwork string
}
type runtimeClient struct {
	Client
	network *net.IPNet
}
type Server struct {
	config      Config
	backend     Backend
	clients     []runtimeClient
	mu          sync.Mutex
	connection  net.PacketConn
	inflight    chan struct{}
	warned      map[string]time.Time
	authLimiter *ratelimit.Limiter
}

func New(config Config, backend Backend) (*Server, error) {
	if len(config.Clients) == 0 && (config.Secret != "" || config.AllowedNetwork != "") {
		config.Clients = []Client{{Name: "legacy", Network: config.AllowedNetwork, Secret: config.Secret, AllowPAP: true, AllowAccounting: true}}
	}
	if len(config.Clients) == 0 {
		return nil, fmt.Errorf("at least one active RADIUS client is required")
	}
	clients := make([]runtimeClient, 0, len(config.Clients))
	for _, client := range config.Clients {
		if len(client.Secret) < 16 {
			return nil, fmt.Errorf("RADIUS client %q secret must contain at least 16 characters", client.Name)
		}
		_, network, err := net.ParseCIDR(client.Network)
		if err != nil {
			return nil, fmt.Errorf("RADIUS client %q has invalid network: %w", client.Name, err)
		}
		if !client.AllowPAP && !client.AllowAccounting {
			return nil, fmt.Errorf("RADIUS client %q has no enabled methods", client.Name)
		}
		clients = append(clients, runtimeClient{Client: client, network: network})
	}
	return &Server{config: config, backend: backend, clients: clients, authLimiter: ratelimit.New()}, nil
}

func (s *Server) ListenAndServe() error {
	connection, err := net.ListenPacket("udp", s.config.ListenAddress)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.connection = connection
	s.mu.Unlock()
	buffer := make([]byte, 4096)
	for {
		length, remote, readErr := connection.ReadFrom(buffer)
		if readErr != nil {
			if errors.Is(readErr, net.ErrClosed) {
				return nil
			}
			return readErr
		}
		packet := append([]byte(nil), buffer[:length]...)
		// Each Access-Request may cost a 64 MiB password hash: drop packets beyond a bounded number in flight.
		select {
		case s.inflightSlots() <- struct{}{}:
			go func() { defer func() { <-s.inflight }(); s.handle(packet, remote) }()
		default:
			slog.Debug("RADIUS server busy; packet dropped", "remote", remote.String())
		}
	}
}

func (s *Server) inflightSlots() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight == nil {
		s.inflight = make(chan struct{}, 64)
	}
	return s.inflight
}

// warnUnknown logs a packet from an address that is no configured client, at most once a minute per address,
// so spoofed UDP cannot flood the log.
func (s *Server) warnUnknown(remote net.Addr) {
	ip := remoteIP(remote).String()
	s.mu.Lock()
	if s.warned == nil || len(s.warned) > 1000 {
		s.warned = map[string]time.Time{}
	}
	last, seen := s.warned[ip]
	quiet := seen && time.Since(last) < time.Minute
	if !quiet {
		s.warned[ip] = time.Now()
	}
	s.mu.Unlock()
	if !quiet {
		slog.Warn("RADIUS packet from unknown client", "remote", remote.String())
	}
}

func (s *Server) Shutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connection == nil {
		return nil
	}
	return s.connection.Close()
}

func (s *Server) handle(packet []byte, remote net.Addr) {
	ip := remoteIP(remote)
	client := s.clientForIP(ip)
	if client == nil {
		s.warnUnknown(remote)
		return
	}
	request, err := parsePacket(packet)
	if err != nil {
		slog.Debug("invalid RADIUS packet", "remote", remote.String(), "error", err)
		return
	}
	secret := []byte(client.Secret)
	if request.code == 1 && request.messageAuthenticator == nil {
		return
	}
	if request.messageAuthenticator != nil && !validMessageAuthenticator(packet, secret, request.messageAuthenticatorOffset, request.messageAuthenticator) {
		return
	}
	switch request.code {
	case 1:
		if !client.AllowPAP {
			return
		}
		s.handleAccessRequest(request, remote, secret, client.Name)
	case 4:
		if !client.AllowAccounting {
			return
		}
		if !validAccountingRequest(packet, secret) {
			return
		}
		_ = s.backend.Audit(context.Background(), "", "radius.accounting", remote.String(), map[string]any{"username": request.username, "client": client.Name})
		if record, ok := accountingRecord(request); ok {
			if err := s.backend.RecordRADIUSAccounting(context.Background(), client.Name, record); err != nil {
				slog.Warn("record RADIUS accounting", "error", err)
			}
		}
		s.writeResponse(request, remote, 5, nil, secret)
	}
}

func (s *Server) reject(request radiusPacket, remote net.Addr, secret []byte, client, reason, username string) {
	_ = s.backend.Audit(context.Background(), "", "radius.access_rejected", remote.String(), map[string]any{"username": username, "client": client, "reason": reason})
	s.writeResponse(request, remote, 3, nil, secret)
}

// accept answers with the reply attributes that apply to the user.
func (s *Server) accept(ctx context.Context, request radiusPacket, remote net.Addr, secret []byte, client string, user domain.User) {
	var encoded []byte
	if stored, err := s.backend.RADIUSReplyAttributes(ctx, client, user.ID); err == nil {
		for _, a := range stored {
			if b, encErr := EncodeReplyAttribute(a.Name, a.Value); encErr == nil {
				encoded = append(encoded, b...)
			}
		}
	}
	_ = s.backend.Audit(ctx, user.ID, "radius.access_accepted", remote.String(), map[string]any{"client": client})
	s.writeResponse(request, remote, 2, encoded, secret)
}

// handleAccessRequest authenticates a PAP request. Users with a second factor
// (or whom the login policy forces to use one) get an Access-Challenge; the
// NAS answers it with a new Access-Request carrying the State attribute and the
// code in User-Password. Each challenge allows one attempt.
func (s *Server) handleAccessRequest(request radiusPacket, remote net.Addr, secret []byte, client string) {
	ctx := clientaddr.With(context.Background(), remote.String())
	if request.username == "" || len(request.encryptedPassword) == 0 {
		s.writeResponse(request, remote, 3, nil, secret)
		return
	}
	// Per-NAS limit before any password work. A NAS fronts many users, so the allowance is generous; the store
	// separately counts failures per username and address.
	if !s.authLimiter.Allow("auth|"+client, 200, 100) {
		s.writeResponse(request, remote, 3, nil, secret)
		return
	}
	password, err := decryptUserPassword(request.encryptedPassword, secret, request.authenticator[:])
	if err != nil {
		s.writeResponse(request, remote, 3, nil, secret)
		return
	}

	if len(request.state) > 0 { // answer to an Access-Challenge
		userID, err := s.backend.ConsumeRADIUSChallenge(ctx, string(request.state), client)
		if err != nil {
			s.reject(request, remote, secret, client, "unknown or expired challenge", request.username)
			return
		}
		if err = s.backend.VerifySecondFactor(ctx, userID, strings.TrimSpace(password)); err != nil {
			s.reject(request, remote, secret, client, "second factor failed", request.username)
			return
		}
		user := domain.User{ID: userID, Username: request.username}
		if allowed, aerr := s.backend.RADIUSUserAllowed(ctx, client, userID); aerr != nil || !allowed {
			s.reject(request, remote, secret, client, "not permitted on this client", request.username)
			return
		}
		s.accept(ctx, request, remote, secret, client, user)
		return
	}

	user, err := s.backend.Authenticate(ctx, request.username, password)
	if err != nil {
		s.reject(request, remote, secret, client, "bad credentials", request.username)
		return
	}
	if allowed, aerr := s.backend.RADIUSUserAllowed(ctx, client, user.ID); aerr != nil || !allowed {
		s.reject(request, remote, secret, client, "not permitted on this client", request.username)
		return
	}
	status, err := s.backend.MFAStatus(ctx, user.ID)
	if err != nil {
		s.reject(request, remote, secret, client, "internal error", request.username)
		return
	}
	if status.Enabled {
		state, cerr := s.backend.CreateRADIUSChallenge(ctx, user.ID, client)
		if cerr != nil {
			s.reject(request, remote, secret, client, "internal error", request.username)
			return
		}
		message, _ := attribute(18, []byte("Enter your authentication code"))
		stateAttr, _ := attribute(24, []byte(state))
		s.writeResponse(request, remote, 11, append(message, stateAttr...), secret)
		return
	}
	if decision, perr := s.backend.EvaluateAuthenticationPolicy(ctx, user.ID, "login"); perr != nil || decision.RequireMFA {
		s.reject(request, remote, secret, client, "policy requires a second factor that is not enrolled", request.username)
		return
	}
	s.accept(ctx, request, remote, secret, client, user)
}

func (s *Server) clientForIP(ip net.IP) *runtimeClient {
	if ip == nil {
		return nil
	}
	bestBits := -1
	var best *runtimeClient
	for index := range s.clients {
		if !s.clients[index].network.Contains(ip) {
			continue
		}
		ones, _ := s.clients[index].network.Mask.Size()
		if ones > bestBits {
			bestBits, best = ones, &s.clients[index]
		}
	}
	return best
}

func (s *Server) writeResponse(request radiusPacket, remote net.Addr, code byte, attributes []byte, secret []byte) {
	// Answers to Access-Requests carry a Message-Authenticator (RFC 3579), which keeps an answer from being forged by an MD5 collision (BlastRADIUS, CVE-2024-3596).
	macAt := -1
	if code == 2 || code == 3 || code == 11 {
		attributes = append(append([]byte{80, 18}, make([]byte, 16)...), attributes...)
		macAt = 2
	}
	length := 20 + len(attributes)
	if length > 4096 {
		return
	}
	response := make([]byte, length)
	response[0], response[1] = code, request.identifier
	binary.BigEndian.PutUint16(response[2:4], uint16(length))
	copy(response[4:20], request.authenticator[:])
	copy(response[20:], attributes)
	if macAt >= 0 {
		mac := hmac.New(md5.New, secret)
		_, _ = mac.Write(response)
		copy(response[20+macAt:], mac.Sum(nil))
	}
	digestInput := append(append([]byte(nil), response...), secret...)
	digest := md5.Sum(digestInput)
	copy(response[4:20], digest[:])
	if _, err := s.connection.WriteTo(response, remote); err != nil {
		slog.Debug("RADIUS response failed", "error", err)
	}
}

type radiusPacket struct {
	code                       byte
	identifier                 byte
	authenticator              [16]byte
	username                   string
	encryptedPassword          []byte
	messageAuthenticator       []byte
	messageAuthenticatorOffset int
	state                      []byte
	attributes                 map[byte][]byte
}

func parsePacket(packet []byte) (radiusPacket, error) {
	if len(packet) < 20 {
		return radiusPacket{}, fmt.Errorf("packet is too short")
	}
	length := int(binary.BigEndian.Uint16(packet[2:4]))
	if length != len(packet) || length > 4096 {
		return radiusPacket{}, fmt.Errorf("invalid packet length")
	}
	request := radiusPacket{code: packet[0], identifier: packet[1], attributes: map[byte][]byte{}}
	copy(request.authenticator[:], packet[4:20])
	for offset := 20; offset < length; {
		if offset+2 > length {
			return radiusPacket{}, fmt.Errorf("truncated attribute")
		}
		attributeLength := int(packet[offset+1])
		if attributeLength < 2 || offset+attributeLength > length {
			return radiusPacket{}, fmt.Errorf("invalid attribute length")
		}
		value := packet[offset+2 : offset+attributeLength]
		switch packet[offset] {
		case 1:
			request.username = string(value)
		case 24:
			request.state = append([]byte(nil), value...)
		case 2:
			request.encryptedPassword = append([]byte(nil), value...)
		case 80:
			if request.messageAuthenticator != nil || len(value) != 16 {
				return radiusPacket{}, fmt.Errorf("invalid Message-Authenticator")
			}
			request.messageAuthenticator = append([]byte(nil), value...)
			request.messageAuthenticatorOffset = offset + 2
		}
		if _, seen := request.attributes[packet[offset]]; !seen {
			request.attributes[packet[offset]] = append([]byte(nil), value...)
		}
		offset += attributeLength
	}
	return request, nil
}

func decryptUserPassword(encrypted, secret, authenticator []byte) (string, error) {
	if len(encrypted) == 0 || len(encrypted)%16 != 0 || len(authenticator) != 16 {
		return "", fmt.Errorf("invalid encrypted password")
	}
	plain := make([]byte, len(encrypted))
	previous := authenticator
	for offset := 0; offset < len(encrypted); offset += 16 {
		input := append(append([]byte(nil), secret...), previous...)
		digest := md5.Sum(input)
		for index := 0; index < 16; index++ {
			plain[offset+index] = encrypted[offset+index] ^ digest[index]
		}
		previous = encrypted[offset : offset+16]
	}
	return strings.TrimRight(string(plain), "\x00"), nil
}

func validMessageAuthenticator(packet, secret []byte, offset int, expected []byte) bool {
	copyPacket := append([]byte(nil), packet...)
	for index := 0; index < 16; index++ {
		copyPacket[offset+index] = 0
	}
	mac := hmac.New(md5.New, secret)
	_, _ = mac.Write(copyPacket)
	return subtle.ConstantTimeCompare(mac.Sum(nil), expected) == 1
}

func validAccountingRequest(packet, secret []byte) bool {
	if len(packet) < 20 {
		return false
	}
	expected := append([]byte(nil), packet[4:20]...)
	copyPacket := append([]byte(nil), packet...)
	for index := 4; index < 20; index++ {
		copyPacket[index] = 0
	}
	digest := md5.Sum(append(copyPacket, secret...))
	return subtle.ConstantTimeCompare(digest[:], expected) == 1
}

func remoteIP(address net.Addr) net.IP {
	if udp, ok := address.(*net.UDPAddr); ok {
		return udp.IP
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

// accountingRecord extracts the tracked fields of an Accounting-Request.
func accountingRecord(p radiusPacket) (domain.RADIUSAccounting, bool) {
	status := map[uint32]string{1: "start", 2: "stop", 3: "interim"}
	var kind uint32
	if v := p.attributes[40]; len(v) == 4 {
		kind = binary.BigEndian.Uint32(v)
	}
	st, ok := status[kind]
	session := string(p.attributes[44])
	if !ok || session == "" || p.username == "" {
		return domain.RADIUSAccounting{}, false
	}
	u32 := func(code byte) uint64 {
		if v := p.attributes[code]; len(v) == 4 {
			return uint64(binary.BigEndian.Uint32(v))
		}
		return 0
	}
	ip := func(code byte) string {
		if v := p.attributes[code]; len(v) == 4 {
			return net.IP(v).String()
		}
		return ""
	}
	causes := map[uint64]string{1: "user-request", 2: "lost-carrier", 3: "lost-service", 4: "idle-timeout", 5: "session-timeout", 6: "admin-reset", 7: "admin-reboot", 8: "port-error", 9: "nas-error", 10: "nas-request", 11: "nas-reboot"}
	return domain.RADIUSAccounting{
		SessionID: session, Username: p.username, Status: st, NASIP: ip(4), FramedIP: ip(8), TerminateCause: causes[u32(49)],
		InputOctets: u32(42) + u32(52)<<32, OutputOctets: u32(43) + u32(53)<<32, SessionTime: uint32(u32(46)),
	}, true
}
