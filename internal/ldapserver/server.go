package ldapserver

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"nativesso/internal/domain"
)

type Backend interface {
	Authenticate(context.Context, string, string) (domain.User, error)
	DirectorySnapshot(context.Context) (domain.DirectorySnapshot, error)
	Audit(context.Context, string, string, string, map[string]any) error
}

type Config struct {
	ListenAddress string
	BaseDN string
	AllowAnonymous bool
	TLSCertFile string
	TLSKeyFile string
	TLSMode string
	SearchResultLimit int
}

type Server struct { config Config; backend Backend; listener net.Listener; tlsConfig *tls.Config }

type element struct { tag byte; value []byte }

func New(config Config, backend Backend) *Server {
	config.BaseDN = strings.ToLower(strings.TrimSpace(config.BaseDN))
	config.TLSMode = strings.ToLower(strings.TrimSpace(config.TLSMode)); if config.TLSMode == "" { if config.TLSCertFile == "" { config.TLSMode = "plain" } else { config.TLSMode = "ldaps" } }
	if config.SearchResultLimit < 1 { config.SearchResultLimit = 1000 }
	return &Server{config: config, backend: backend}
}

func (s *Server) ListenAndServe() error {
	listener, err := net.Listen("tcp", s.config.ListenAddress)
	if err != nil { return err }
	if s.config.TLSMode == "ldaps" || s.config.TLSMode == "starttls" {
		certificate, loadErr := tls.LoadX509KeyPair(s.config.TLSCertFile, s.config.TLSKeyFile)
		if loadErr != nil { listener.Close(); return loadErr }
		s.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
		if s.config.TLSMode == "ldaps" { listener = tls.NewListener(listener, s.tlsConfig) }
	}
	s.listener = listener
	for {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil { if errors.Is(acceptErr, net.ErrClosed) { return nil }; return acceptErr }
		go s.handleConnection(connection)
	}
}

func (s *Server) Shutdown() error {
	if s.listener == nil { return nil }
	return s.listener.Close()
}

func (s *Server) handleConnection(connection net.Conn) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(10 * time.Minute))
	reader := bufio.NewReader(connection)
	boundUserID := ""
	boundDN := ""
	_, secure := connection.(*tls.Conn)
	for {
		message, err := readElement(reader)
		if err != nil { if !errors.Is(err, io.EOF) { slog.Debug("LDAP connection closed", "error", err) }; return }
		if message.tag != 0x30 { return }
		parts, err := children(message.value)
		if err != nil || len(parts) < 2 || parts[0].tag != 0x02 { return }
		messageID := decodeInteger(parts[0].value)
		operation := parts[1]
		switch operation.tag {
		case 0x60:
			if s.config.TLSMode == "starttls" && !secure { if writeMessage(connection, messageID, resultResponse(0x61, 13, "StartTLS required before bind")) != nil { return }; continue }
			userID, dn, result := s.bind(context.Background(), operation, connection.RemoteAddr().String())
			if result == 0 { boundUserID, boundDN = userID, dn } else { boundUserID, boundDN = "", "" }
			if writeErr := writeMessage(connection, messageID, resultResponse(0x61, result, "")); writeErr != nil { return }
		case 0x63:
			base := searchBase(operation)
			if s.config.TLSMode == "starttls" && !secure && base != "" { if writeMessage(connection, messageID, resultResponse(0x65, 13, "StartTLS required")) != nil { return }; continue }
			if boundDN == "" && !s.config.AllowAnonymous && base != "" { if writeMessage(connection, messageID, resultResponse(0x65, 50, "bind required")) != nil { return }; continue }
			if err = s.search(context.Background(), connection, messageID, operation); err != nil { if writeMessage(connection, messageID, resultResponse(0x65, 80, "search failed")) != nil { return } }
		case 0x77:
			oid, requestErr := extendedRequestOID(operation)
			if requestErr != nil { if writeMessage(connection, messageID, resultResponse(0x78, 2, "malformed extended request")) != nil { return }; continue }
			if oid != "1.3.6.1.4.1.1466.20037" { if writeMessage(connection, messageID, resultResponse(0x78, 53, "extended operation not supported")) != nil { return }; continue }
			if secure || s.config.TLSMode != "starttls" || s.tlsConfig == nil { if writeMessage(connection, messageID, resultResponse(0x78, 53, "StartTLS unavailable")) != nil { return }; continue }
			if boundDN != "" || reader.Buffered() != 0 { if writeMessage(connection, messageID, resultResponse(0x78, 1, "StartTLS must begin before bind and without pipelined data")) != nil { return }; continue }
			if writeMessage(connection, messageID, resultResponse(0x78, 0, "")) != nil { return }
			tlsConnection := tls.Server(connection, s.tlsConfig)
			if err = tlsConnection.Handshake(); err != nil { return }
			connection, reader, secure = tlsConnection, bufio.NewReader(tlsConnection), true
		case 0x42:
			return
		case 0x66:
			_ = writeMessage(connection, messageID, resultResponse(0x67, 53, "read-only directory"))
		case 0x68:
			_ = writeMessage(connection, messageID, resultResponse(0x69, 53, "read-only directory"))
		case 0x4a:
			_ = writeMessage(connection, messageID, resultResponse(0x6b, 53, "read-only directory"))
		default:
			_ = writeMessage(connection, messageID, resultResponse(0x78, 53, "operation not supported"))
		}
		_ = boundUserID
	}
}

func (s *Server) bind(ctx context.Context, operation element, remote string) (string, string, int) {
	parts, err := children(operation.value)
	if err != nil || len(parts) < 3 || parts[0].tag != 0x02 || decodeInteger(parts[0].value) != 3 || parts[1].tag != 0x04 || parts[2].tag != 0x80 { return "", "", 2 }
	dn, password := strings.TrimSpace(string(parts[1].value)), string(parts[2].value)
	if dn == "" && password == "" && s.config.AllowAnonymous { return "", "anonymous", 0 }
	username, ok := s.usernameFromDN(dn)
	if !ok { return "", "", 49 }
	user, err := s.backend.Authenticate(ctx, username, password)
	if err != nil { _ = s.backend.Audit(ctx, "", "ldap.bind_failed", remote, map[string]any{"username": username}); return "", "", 49 }
	_ = s.backend.Audit(ctx, user.ID, "ldap.bind_succeeded", remote, map[string]any{})
	return user.ID, dn, 0
}

func (s *Server) usernameFromDN(dn string) (string, bool) {
	trimmed := strings.TrimSpace(dn)
	if !strings.Contains(trimmed, "=") { return trimmed, trimmed != "" }
	suffix := ",ou=users," + s.config.BaseDN
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "uid=") || !strings.HasSuffix(lower, suffix) { return "", false }
	username := unescapeDN(trimmed[4:len(trimmed)-len(suffix)])
	return username, username != ""
}

func (s *Server) search(ctx context.Context, writer io.Writer, messageID int, operation element) error {
	parts, err := children(operation.value)
	if err != nil || len(parts) < 8 { return fmt.Errorf("malformed search") }
	baseDN := strings.ToLower(strings.TrimSpace(string(parts[0].value)))
	scope := decodeInteger(parts[1].value)
	sizeLimit := decodeInteger(parts[3].value)
	if sizeLimit == 0 || sizeLimit > s.config.SearchResultLimit { sizeLimit = s.config.SearchResultLimit }
	filter := parts[6]
	requested := requestedAttributes(parts[7])
	if baseDN == "" {
		root := attributes{"objectClass": {"top"}, "vendorName": {"NativeSSO"}, "vendorVersion": {"milestone-3"}, "supportedLDAPVersion": {"3"}, "namingContexts": {s.config.BaseDN}}
		if s.config.TLSMode == "starttls" { root["supportedExtension"] = []string{"1.3.6.1.4.1.1466.20037"} }
		entry := directoryEntry{"": root}
		if err = sendEntries(writer, messageID, entry, filter, requested, sizeLimit); err != nil { return err }
		return writeMessage(writer, messageID, resultResponse(0x65, 0, ""))
	}
	snapshot, err := s.backend.DirectorySnapshot(ctx)
	if err != nil { return err }
	entries := s.entries(snapshot)
	selected := directoryEntry{}
	for dn, attributes := range entries { if inScope(strings.ToLower(dn), baseDN, scope) { selected[dn] = attributes } }
	if err = sendEntries(writer, messageID, selected, filter, requested, sizeLimit); err != nil { return err }
	return writeMessage(writer, messageID, resultResponse(0x65, 0, ""))
}

func searchBase(operation element) string {
	parts, err := children(operation.value); if err != nil || len(parts) == 0 { return "invalid" }
	return strings.TrimSpace(string(parts[0].value))
}

func extendedRequestOID(operation element) (string, error) {
	parts, err := children(operation.value); if err != nil || len(parts) != 1 || parts[0].tag != 0x80 { return "", fmt.Errorf("requestName is required without a requestValue") }
	return string(parts[0].value), nil
}

type attributes map[string][]string
type directoryEntry map[string]attributes

func (s *Server) entries(snapshot domain.DirectorySnapshot) directoryEntry {
	result := directoryEntry{}
	result[s.config.BaseDN] = attributes{"objectClass": {"top", "domain"}, "dc": {firstDC(s.config.BaseDN)}}
	result["ou=users,"+s.config.BaseDN] = attributes{"objectClass": {"top", "organizationalUnit"}, "ou": {"users"}}
	result["ou=groups,"+s.config.BaseDN] = attributes{"objectClass": {"top", "organizationalUnit"}, "ou": {"groups"}}
	for _, user := range snapshot.Users {
		if !user.Active { continue }
		dn := "uid=" + escapeDN(user.Username) + ",ou=users," + s.config.BaseDN
		values := attributes{"objectClass": {"top", "person", "organizationalPerson", "inetOrgPerson"}, "uid": {user.Username}, "cn": {user.DisplayName}, "sn": {user.DisplayName}}
		if user.Email != "" { values["mail"] = []string{user.Email} }
		result[dn] = values
	}
	for _, group := range snapshot.Groups {
		dn := "cn=" + escapeDN(group.Name) + ",ou=groups," + s.config.BaseDN
		values := attributes{"objectClass": {"top", "groupOfNames"}, "cn": {group.Name}}
		for _, username := range group.Members { values["member"] = append(values["member"], "uid="+escapeDN(username)+",ou=users,"+s.config.BaseDN) }
		for _, child := range group.Children { values["member"] = append(values["member"], "cn="+escapeDN(child)+",ou=groups,"+s.config.BaseDN) }
		if len(values["member"]) == 0 { values["member"] = []string{dn} }
		result[dn] = values
	}
	return result
}

func sendEntries(writer io.Writer, messageID int, entries directoryEntry, filter element, requested map[string]bool, limit int) error {
	count := 0
	for dn, values := range entries {
		if !matchFilter(filter, values) { continue }
		if limit > 0 && count >= limit { break }
		var partial []byte
		for name, value := range values {
			if len(requested) > 0 && !requested["*"] && !requested[strings.ToLower(name)] { continue }
			var set []byte
			for _, item := range value { set = append(set, encodeElement(0x04, []byte(item))...) }
			partial = append(partial, encodeElement(0x30, append(encodeElement(0x04, []byte(name)), encodeElement(0x31, set)...))...)
		}
		body := append(encodeElement(0x04, []byte(dn)), encodeElement(0x30, partial)...)
		if err := writeMessage(writer, messageID, encodeElement(0x64, body)); err != nil { return err }
		count++
	}
	return nil
}

func matchFilter(filter element, values attributes) bool {
	switch filter.tag {
	case 0x87:
		_, ok := attribute(values, string(filter.value)); return ok
	case 0xa3:
		parts, err := children(filter.value); if err != nil || len(parts) != 2 { return false }
		actual, ok := attribute(values, string(parts[0].value)); if !ok { return false }
		wanted := strings.ToLower(string(parts[1].value)); for _, value := range actual { if strings.ToLower(value) == wanted { return true } }; return false
	case 0xa0:
		parts, err := children(filter.value); if err != nil { return false }; for _, child := range parts { if !matchFilter(child, values) { return false } }; return true
	case 0xa1:
		parts, err := children(filter.value); if err != nil { return false }; for _, child := range parts { if matchFilter(child, values) { return true } }; return false
	case 0xa2:
		parts, err := children(filter.value); return err == nil && len(parts) == 1 && !matchFilter(parts[0], values)
	default:
		return false
	}
}

func attribute(values attributes, name string) ([]string, bool) {
	for key, value := range values { if strings.EqualFold(key, name) { return value, true } }
	return nil, false
}

func requestedAttributes(sequence element) map[string]bool {
	result := map[string]bool{}
	parts, err := children(sequence.value); if err != nil { return result }
	for _, part := range parts { result[strings.ToLower(string(part.value))] = true }
	return result
}

func inScope(dn, base string, scope int) bool {
	if scope == 0 { return dn == base }
	if scope == 1 { return strings.HasSuffix(dn, ","+base) && strings.Count(dn, ",") == strings.Count(base, ",")+1 }
	return dn == base || strings.HasSuffix(dn, ","+base)
}

func firstDC(base string) string { first := strings.Split(base, ",")[0]; return strings.TrimPrefix(first, "dc=") }
func escapeDN(value string) string { replacer := strings.NewReplacer("\\", "\\5c", ",", "\\2c", "=", "\\3d", "+", "\\2b", "<", "\\3c", ">", "\\3e", ";", "\\3b"); return replacer.Replace(value) }
func unescapeDN(value string) string { replacer := strings.NewReplacer("\\2c", ",", "\\2C", ",", "\\3d", "=", "\\3D", "=", "\\2b", "+", "\\2B", "+", "\\3c", "<", "\\3C", "<", "\\3e", ">", "\\3E", ">", "\\3b", ";", "\\3B", ";", "\\5c", "\\", "\\5C", "\\"); return replacer.Replace(value) }

func resultResponse(tag byte, code int, diagnostic string) []byte {
	body := append(encodeElement(0x0a, encodeInteger(code)), encodeElement(0x04, nil)...)
	body = append(body, encodeElement(0x04, []byte(diagnostic))...)
	return encodeElement(tag, body)
}

func writeMessage(writer io.Writer, messageID int, operation []byte) error {
	body := append(encodeElement(0x02, encodeInteger(messageID)), operation...)
	_, err := writer.Write(encodeElement(0x30, body))
	return err
}

func readElement(reader *bufio.Reader) (element, error) {
	tag, err := reader.ReadByte(); if err != nil { return element{}, err }
	length, err := readLength(reader); if err != nil { return element{}, err }
	if length < 0 || length > 4*1024*1024 { return element{}, fmt.Errorf("invalid BER length") }
	value := make([]byte, length); if _, err = io.ReadFull(reader, value); err != nil { return element{}, err }
	return element{tag: tag, value: value}, nil
}

func readLength(reader *bufio.Reader) (int, error) {
	first, err := reader.ReadByte(); if err != nil { return 0, err }
	if first&0x80 == 0 { return int(first), nil }
	count := int(first & 0x7f); if count == 0 || count > 4 { return 0, fmt.Errorf("unsupported BER length") }
	value := 0; for index := 0; index < count; index++ { next, readErr := reader.ReadByte(); if readErr != nil { return 0, readErr }; value = value<<8 | int(next) }
	return value, nil
}

func children(value []byte) ([]element, error) {
	reader := bufio.NewReader(strings.NewReader(string(value)))
	var result []element
	for {
		if _, err := reader.Peek(1); errors.Is(err, io.EOF) { break } else if err != nil { return nil, err }
		item, err := readElement(reader)
		if err != nil { return nil, err }
		result = append(result, item)
	}
	return result, nil
}

func encodeElement(tag byte, value []byte) []byte { result := []byte{tag}; result = append(result, encodeLength(len(value))...); return append(result, value...) }
func encodeLength(length int) []byte { if length < 128 { return []byte{byte(length)} }; buffer := make([]byte, 4); binary.BigEndian.PutUint32(buffer, uint32(length)); index := 0; for index < 3 && buffer[index] == 0 { index++ }; return append([]byte{0x80 | byte(4-index)}, buffer[index:]...) }
func encodeInteger(value int) []byte { if value == 0 { return []byte{0} }; var output []byte; for value > 0 { output = append([]byte{byte(value)}, output...); value >>= 8 }; if output[0]&0x80 != 0 { output = append([]byte{0}, output...) }; return output }
func decodeInteger(value []byte) int { result := 0; for _, item := range value { result = result<<8 | int(item) }; return result }
