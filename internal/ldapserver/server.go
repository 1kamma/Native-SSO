package ldapserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"nativesso/internal/clientaddr"
	"nativesso/internal/domain"
	"nativesso/internal/ratelimit"
)

type Backend interface {
	Authenticate(context.Context, string, string) (domain.User, error)
	DirectorySnapshot(context.Context) (domain.DirectorySnapshot, error)
	Audit(context.Context, string, string, string, map[string]any) error
	LDAPBindAllowed(ctx context.Context, userID, groupID string) (bool, error)
	// LDAPCredentialVersion changes whenever the user's password does, so a connection bound with the old one can be refused.
	LDAPCredentialVersion(ctx context.Context, userID string) (string, error)
}

type Config struct {
	ListenAddress     string
	BaseDN            string
	AllowAnonymous    bool
	TLSCertFile       string
	TLSKeyFile        string
	TLSMode           string
	SearchResultLimit int
	// Compat "ad" adds Active Directory style attributes (sAMAccountName, userPrincipalName, memberOf).
	Compat string
	// BindGroupID restricts binding to members of that group; AnonAttributes
	// (lower-case) limits what unauthenticated searches can see.
	BindGroupID    string
	AnonAttributes []string
}

type Server struct {
	config      Config
	backend     Backend
	listener    net.Listener
	tlsConfig   *tls.Config
	connMu      sync.Mutex
	connTotal   int
	connPerHost map[string]int

	bindLimiter *ratelimit.Limiter

	snapshotMu      sync.Mutex
	snapshotAt      time.Time
	snapshotEntries directoryEntry
	snapshotUsers   map[string]bool // active user IDs in the cached snapshot
}

type element struct {
	tag   byte
	value []byte
}

func New(config Config, backend Backend) *Server {
	config.BaseDN = strings.ToLower(strings.TrimSpace(config.BaseDN))
	config.TLSMode = strings.ToLower(strings.TrimSpace(config.TLSMode))
	if config.TLSMode == "" {
		if config.TLSCertFile == "" {
			config.TLSMode = "plain"
		} else {
			config.TLSMode = "ldaps"
		}
	}
	if config.SearchResultLimit < 1 {
		config.SearchResultLimit = 1000
	}
	return &Server{config: config, backend: backend, bindLimiter: ratelimit.New()}
}

func (s *Server) ListenAndServe() error {
	listener, err := net.Listen("tcp", s.config.ListenAddress)
	if err != nil {
		return err
	}
	if s.config.TLSMode == "ldaps" || s.config.TLSMode == "starttls" {
		certificate, loadErr := tls.LoadX509KeyPair(s.config.TLSCertFile, s.config.TLSKeyFile)
		if loadErr != nil {
			listener.Close()
			return loadErr
		}
		s.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
		if s.config.TLSMode == "ldaps" {
			listener = tls.NewListener(listener, s.tlsConfig)
		}
	}
	s.listener = listener
	for {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			if errors.Is(acceptErr, net.ErrClosed) {
				return nil
			}
			return acceptErr
		}
		release, ok := s.admit(connection)
		if !ok {
			connection.Close()
			continue
		}
		go func() { defer release(); s.handleConnection(connection) }()
	}
}

const (
	preBindLifetime     = 60 * time.Second
	maxOpsPerSecond     = 50
	maxPreBindOps       = 20
	snapshotTTL         = 5 * time.Second
	searchTimeout       = 15 * time.Second
	maxConnections      = 512
	maxConnectionsPerIP = 32
	preBindMessageLimit = 64 * 1024
	preBindIdleTimeout  = 30 * time.Second
	boundIdleTimeout    = 5 * time.Minute
	maxFilterDepth      = 16
)

// admit limits concurrent connections overall and per client address, so unauthenticated clients cannot hold unbounded memory and goroutines.
func (s *Server) admit(connection net.Conn) (func(), bool) {
	host := clientKey(connection.RemoteAddr().String())
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.connTotal >= maxConnections || s.connPerHost[host] >= maxConnectionsPerIP {
		return nil, false
	}
	if s.connPerHost == nil {
		s.connPerHost = map[string]int{}
	}
	s.connTotal++
	s.connPerHost[host]++
	return func() {
		s.connMu.Lock()
		s.connTotal--
		if s.connPerHost[host]--; s.connPerHost[host] <= 0 {
			delete(s.connPerHost, host)
		}
		s.connMu.Unlock()
	}, true
}

// clientKey identifies a client for connection and rate limits. An IPv6 address
// is reduced to its /64, because one subscriber normally controls a whole /64.
func clientKey(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return host
}

func (s *Server) Shutdown() error {
	if s.listener == nil {
		return nil
	}
	return s.listener.Close()
}

func (s *Server) handleConnection(connection net.Conn) {
	defer connection.Close()
	// A malformed message must never take the whole directory service down.
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.Error("LDAP connection handler panicked", "panic", recovered, "remote", connection.RemoteAddr().String())
		}
	}()
	started := time.Now()
	lifetime := started.Add(preBindLifetime)
	_ = connection.SetDeadline(lifetime)
	reader := bufio.NewReader(connection)
	boundUserID := ""
	boundDN := ""
	boundVersion := ""
	_, secure := connection.(*tls.Conn)
	windowStart, windowOps := time.Now(), 0
	for {
		// A client that has not authenticated gets little time, small messages and few operations; it can still ask for the root DSE.
		// "Authenticated" means a real user: an anonymous bind gets the unauthenticated limits too.
		authenticated := boundUserID != ""
		idle, limit := boundIdleTimeout, 4*1024*1024
		if !authenticated {
			idle, limit = preBindIdleTimeout, preBindMessageLimit
		}
		deadline := time.Now().Add(idle)
		if deadline.After(lifetime) {
			deadline = lifetime
		}
		_ = connection.SetReadDeadline(deadline)
		message, err := readElementLimit(reader, limit)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				slog.Debug("LDAP connection closed", "error", err)
			}
			return
		}
		if message.tag != 0x30 {
			return
		}
		parts, err := children(message.value)
		if err != nil || len(parts) < 2 || parts[0].tag != 0x02 {
			return
		}
		messageID := decodeInteger(parts[0].value)
		if messageID < 0 {
			return
		}
		if time.Since(windowStart) >= time.Second {
			windowStart, windowOps = time.Now(), 0
		}
		windowOps++
		if (authenticated && windowOps > maxOpsPerSecond) || (!authenticated && windowOps > maxPreBindOps) {
			_ = writeMessage(connection, messageID, resultResponse(0x78, 51, "too many operations"))
			return
		}
		operation := parts[1]
		switch operation.tag {
		case 0x60:
			if s.config.TLSMode == "starttls" && !secure {
				if writeMessage(connection, messageID, resultResponse(0x61, 13, "StartTLS required before bind")) != nil {
					return
				}
				continue
			}
			userID, dn, result := s.bind(context.Background(), operation, connection.RemoteAddr().String(), secure)
			if result == 0 {
				boundUserID, boundDN = userID, dn
				boundVersion = ""
				if userID != "" {
					// A password changed after this point ends the session at its next search.
					if version, verr := s.backend.LDAPCredentialVersion(context.Background(), userID); verr == nil {
						boundVersion = version
					} else {
						boundUserID, boundDN = "", ""
						result = 49
					}
				}
				if userID != "" && result == 0 {
					lifetime = started.Add(10 * time.Minute)
					_ = connection.SetDeadline(lifetime)
				}
			} else {
				boundUserID, boundDN = "", ""
			}
			if writeErr := writeMessage(connection, messageID, resultResponse(0x61, result, "")); writeErr != nil {
				return
			}
		case 0x63:
			base := searchBase(operation)
			if s.config.TLSMode == "starttls" && !secure && base != "" {
				if writeMessage(connection, messageID, resultResponse(0x65, 13, "StartTLS required")) != nil {
					return
				}
				continue
			}
			if boundDN == "" && !s.config.AllowAnonymous && base != "" {
				if writeMessage(connection, messageID, resultResponse(0x65, 50, "bind required")) != nil {
					return
				}
				continue
			}
			var controls []element
			if len(parts) > 2 && parts[2].tag == 0xa0 {
				controls, _ = children(parts[2].value)
			}
			searchContext, cancel := context.WithTimeout(context.Background(), searchTimeout)
			err = s.search(searchContext, connection, messageID, operation, controls, boundUserID, boundVersion)
			cancel()
			if err != nil {
				if writeMessage(connection, messageID, resultResponse(0x65, 80, "search failed")) != nil {
					return
				}
			}
		case 0x77:
			oid, requestErr := extendedRequestOID(operation)
			if requestErr != nil {
				if writeMessage(connection, messageID, resultResponse(0x78, 2, "malformed extended request")) != nil {
					return
				}
				continue
			}
			if oid != "1.3.6.1.4.1.1466.20037" {
				if writeMessage(connection, messageID, resultResponse(0x78, 53, "extended operation not supported")) != nil {
					return
				}
				continue
			}
			if secure || s.config.TLSMode != "starttls" || s.tlsConfig == nil {
				if writeMessage(connection, messageID, resultResponse(0x78, 53, "StartTLS unavailable")) != nil {
					return
				}
				continue
			}
			if boundDN != "" || reader.Buffered() != 0 {
				if writeMessage(connection, messageID, resultResponse(0x78, 1, "StartTLS must begin before bind and without pipelined data")) != nil {
					return
				}
				continue
			}
			if writeMessage(connection, messageID, resultResponse(0x78, 0, "")) != nil {
				return
			}
			tlsConnection := tls.Server(connection, s.tlsConfig)
			if err = tlsConnection.Handshake(); err != nil {
				return
			}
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
	}
}

func (s *Server) bind(ctx context.Context, operation element, remote string, secure bool) (string, string, int) {
	parts, err := children(operation.value)
	if err != nil || len(parts) < 3 || parts[0].tag != 0x02 || decodeInteger(parts[0].value) != 3 || parts[1].tag != 0x04 {
		return "", "", 2
	}
	if parts[2].tag == 0xa3 {
		return s.saslBind(ctx, parts[2], remote, secure)
	}
	if parts[2].tag != 0x80 {
		return "", "", 2
	}
	dn, password := strings.TrimSpace(string(parts[1].value)), string(parts[2].value)
	if dn == "" && password == "" && s.config.AllowAnonymous {
		return "", "anonymous", 0
	}
	username, ok := s.usernameFromDN(dn)
	if !ok {
		return "", "", 49
	}
	// Counted against the real client address by the store (its own budget for LDAP), and limited in memory before
	// any password is hashed, so a flood of binds cannot turn into a flood of Argon2 or upstream directory binds.
	if !s.bindAllowed(ctx, remote) {
		return "", "", 51 // busy: not "invalid credentials", so a legitimate client can tell it is being throttled
	}
	ctx = clientaddr.With(ctx, remote)
	user, err := s.backend.Authenticate(ctx, username, password)
	if err != nil {
		_ = s.backend.Audit(ctx, "", "ldap.bind_failed", remote, map[string]any{"username": username})
		return "", "", 49
	}
	if !s.bindPermitted(ctx, user.ID, remote) {
		return "", "", 49
	}
	_ = s.backend.Audit(ctx, user.ID, "ldap.bind_succeeded", remote, map[string]any{})
	return user.ID, dn, 0
}

// saslBind implements SASL PLAIN (RFC 4616), which sends the password in the
// clear and is therefore refused on unencrypted, non-loopback connections.
func (s *Server) saslBind(ctx context.Context, credentials element, remote string, secure bool) (string, string, int) {
	fields, err := children(credentials.value)
	if err != nil || len(fields) < 1 {
		return "", "", 2
	}
	if !strings.EqualFold(string(fields[0].value), "PLAIN") {
		return "", "", 7
	} // authMethodNotSupported
	host, _, _ := net.SplitHostPort(remote)
	if ip := net.ParseIP(host); !secure && (ip == nil || !ip.IsLoopback()) {
		return "", "", 13
	}
	if len(fields) < 2 {
		return "", "", 49
	}
	segments := strings.Split(string(fields[1].value), "\x00")
	if len(segments) != 3 {
		return "", "", 49
	}
	authzid, authcid, password := segments[0], segments[1], segments[2]
	username := authcid
	if u, ok := s.usernameFromDN(authcid); ok && strings.Contains(authcid, "=") {
		username = u
	}
	if authzid != "" && !strings.EqualFold(strings.TrimPrefix(authzid, "u:"), username) {
		return "", "", 49
	} // no impersonation
	// Counted against the real client address by the store (its own budget for LDAP), and limited in memory before
	// any password is hashed, so a flood of binds cannot turn into a flood of Argon2 or upstream directory binds.
	if !s.bindAllowed(ctx, remote) {
		return "", "", 51 // busy: not "invalid credentials", so a legitimate client can tell it is being throttled
	}
	ctx = clientaddr.With(ctx, remote)
	user, err := s.backend.Authenticate(ctx, username, password)
	if err != nil {
		_ = s.backend.Audit(ctx, "", "ldap.bind_failed", remote, map[string]any{"username": username, "mechanism": "PLAIN"})
		return "", "", 49
	}
	if !s.bindPermitted(ctx, user.ID, remote) {
		return "", "", 49
	}
	_ = s.backend.Audit(ctx, user.ID, "ldap.bind_succeeded", remote, map[string]any{"mechanism": "PLAIN"})
	return user.ID, "uid=" + escapeDN(user.Username) + ",ou=users," + s.config.BaseDN, 0
}

// bindPermitted applies the group policy after the password was verified. A
// refusal looks like bad credentials so group membership is not revealed.
func (s *Server) bindPermitted(ctx context.Context, userID, remote string) bool {
	if s.config.BindGroupID == "" {
		return true
	}
	ok, err := s.backend.LDAPBindAllowed(ctx, userID, s.config.BindGroupID)
	if err == nil && ok {
		return true
	}
	_ = s.backend.Audit(ctx, userID, "ldap.bind_denied_by_policy", remote, map[string]any{})
	return false
}

// bindAllowed is the in-memory limit on binds from one client network, applied before any password work. An
// application server fronting many users from one address does two binds per login (search, then bind), so the
// allowance for a spike is generous (a burst of 150: 75 logins at once) but the sustained rate is modest (10 a second,
// 600 binds a minute), so one network cannot drive a flood of Argon2 hashes or upstream binds. A refusal is audited
// at most once a minute per client.
func (s *Server) bindAllowed(ctx context.Context, remote string) bool {
	key := ratelimit.ClientKey(remote)
	if s.bindLimiter.Allow("bind|"+key, 150, 10) {
		return true
	}
	if s.bindLimiter.Allow("bind-audit|"+key, 1, 1.0/60) {
		_ = s.backend.Audit(ctx, "", "ldap.bind_rate_limited", remote, map[string]any{})
	}
	return false
}

func (s *Server) usernameFromDN(dn string) (string, bool) {
	trimmed := strings.TrimSpace(dn)
	if !strings.Contains(trimmed, "=") {
		return trimmed, trimmed != ""
	}
	suffix := ",ou=users," + s.config.BaseDN
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "uid=") || !strings.HasSuffix(lower, suffix) {
		return "", false
	}
	username := unescapeDN(trimmed[4 : len(trimmed)-len(suffix)])
	return username, username != ""
}

func (s *Server) search(ctx context.Context, writer io.Writer, messageID int, operation element, controls []element, boundUserID, boundVersion string) error {
	anonymous := boundUserID == ""
	parts, err := children(operation.value)
	if err != nil || len(parts) < 8 {
		return fmt.Errorf("malformed search")
	}
	baseDN := strings.ToLower(strings.TrimSpace(string(parts[0].value)))
	scope := decodeInteger(parts[1].value)
	if scope < 0 || scope > 2 {
		return writeMessage(writer, messageID, resultResponse(0x65, 2, "invalid scope"))
	}
	sizeLimit := decodeInteger(parts[3].value)
	if sizeLimit <= 0 || sizeLimit > s.config.SearchResultLimit {
		sizeLimit = s.config.SearchResultLimit
	}
	filter, filterErr := parseFilter(parts[6])
	if filterErr != nil {
		return writeMessage(writer, messageID, resultResponse(0x65, 2, filterErr.Error()))
	}
	requested := requestedAttributes(parts[7])
	if baseDN == "" {
		root := attributes{"objectClass": {"top"}, "vendorName": {"NativeSSO"}, "supportedLDAPVersion": {"3"}, "namingContexts": {s.config.BaseDN}, "supportedControl": {pagedResultsOID}, "supportedSASLMechanisms": {"PLAIN"}}
		if s.config.TLSMode == "starttls" {
			root["supportedExtension"] = []string{"1.3.6.1.4.1.1466.20037"}
		}
		entry := directoryEntry{"": root}
		if err = sendEntries(ctx, writer, messageID, entry, filter, requested, sizeLimit); err != nil {
			return err
		}
		return writeMessage(writer, messageID, resultResponse(0x65, 0, ""))
	}
	entries, activeUsers, err := s.cachedEntries(ctx)
	if err != nil {
		return err
	}
	// A user who was disabled after binding loses access at the next search.
	if boundUserID != "" && !activeUsers[boundUserID] {
		return writeMessage(writer, messageID, resultResponse(0x65, 50, "account no longer permitted"))
	}
	// Leaving the bind group takes effect at the next search, not when the cached directory expires.
	if boundUserID != "" && s.config.BindGroupID != "" {
		if ok, gerr := s.backend.LDAPBindAllowed(ctx, boundUserID, s.config.BindGroupID); gerr != nil || !ok {
			return writeMessage(writer, messageID, resultResponse(0x65, 50, "account no longer permitted"))
		}
	}
	// A password change takes effect at the next search too, not when the connection ends.
	if boundUserID != "" {
		if version, verr := s.backend.LDAPCredentialVersion(ctx, boundUserID); verr != nil || version != boundVersion {
			return writeMessage(writer, messageID, resultResponse(0x65, 50, "credentials changed"))
		}
	}
	if anonymous {
		attrs := s.config.AnonAttributes
		if len(attrs) == 0 {
			attrs = []string{"uid", "cn", "objectClass"}
		}
		entries = restrictAttributes(entries, attrs)
	}
	selected := directoryEntry{}
	for dn, attributes := range entries {
		if inScope(strings.ToLower(dn), baseDN, scope) {
			selected[dn] = attributes
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	paged, pageSize, offset, pagedErr := parsePagedControl(controls)
	if pagedErr != nil {
		return writeMessage(writer, messageID, resultResponse(0x65, 2, pagedErr.Error()))
	}
	if !paged {
		if err = sendEntries(ctx, writer, messageID, selected, filter, requested, sizeLimit); err != nil {
			return err
		}
		return writeMessage(writer, messageID, resultResponse(0x65, 0, ""))
	}
	// Paged search: a stable order lets the cookie be a plain offset into the matches.
	if pageSize > s.config.SearchResultLimit {
		pageSize = s.config.SearchResultLimit
	}
	matched := []string{}
	for dn, values := range selected {
		if err = ctx.Err(); err != nil {
			return err
		}
		if filter.match(values) {
			matched = append(matched, dn)
		}
	}
	sort.Strings(matched)
	if offset > len(matched) {
		offset = len(matched)
	}
	end := offset + pageSize
	if end > len(matched) {
		end = len(matched)
	}
	page := directoryEntry{}
	for _, dn := range matched[offset:end] {
		page[dn] = selected[dn]
	}
	if err = sendEntries(ctx, writer, messageID, page, nil, requested, 0); err != nil {
		return err
	}
	cookie := ""
	if end < len(matched) {
		cookie = fmt.Sprintf("o:%d", end)
	}
	return writeMessageControls(writer, messageID, resultResponse(0x65, 0, ""), pagedResponseControl(len(matched), cookie))
}

func searchBase(operation element) string {
	parts, err := children(operation.value)
	if err != nil || len(parts) == 0 {
		return "invalid"
	}
	return strings.TrimSpace(string(parts[0].value))
}

func extendedRequestOID(operation element) (string, error) {
	parts, err := children(operation.value)
	if err != nil || len(parts) != 1 || parts[0].tag != 0x80 {
		return "", fmt.Errorf("requestName is required without a requestValue")
	}
	return string(parts[0].value), nil
}

type attributes map[string][]string
type directoryEntry map[string]attributes

// cachedEntries returns the directory entries, rebuilding them from the database
// at most once per snapshotTTL so a stream of searches cannot turn into a stream
// of queries. It also returns the IDs of active users for bound-session checks.
func (s *Server) cachedEntries(ctx context.Context) (directoryEntry, map[string]bool, error) {
	s.snapshotMu.Lock()
	defer s.snapshotMu.Unlock()
	if s.snapshotEntries != nil && time.Since(s.snapshotAt) < snapshotTTL {
		return s.snapshotEntries, s.snapshotUsers, nil
	}
	snapshot, err := s.backend.DirectorySnapshot(ctx)
	if err != nil {
		return nil, nil, err
	}
	active := map[string]bool{}
	for _, user := range snapshot.Users {
		if user.Active {
			active[user.ID] = true
		}
	}
	s.snapshotEntries, s.snapshotUsers, s.snapshotAt = s.entries(snapshot), active, time.Now()
	return s.snapshotEntries, active, nil
}

func (s *Server) entries(snapshot domain.DirectorySnapshot) directoryEntry {
	result := directoryEntry{}
	result[s.config.BaseDN] = attributes{"objectClass": {"top", "domain"}, "dc": {firstDC(s.config.BaseDN)}}
	result["ou=users,"+s.config.BaseDN] = attributes{"objectClass": {"top", "organizationalUnit"}, "ou": {"users"}}
	result["ou=groups,"+s.config.BaseDN] = attributes{"objectClass": {"top", "organizationalUnit"}, "ou": {"groups"}}
	memberOf := effectiveMemberOf(snapshot, s.config.BaseDN)
	for _, user := range snapshot.Users {
		if !user.Active {
			continue
		}
		dn := "uid=" + escapeDN(user.Username) + ",ou=users," + s.config.BaseDN
		values := attributes{"objectClass": {"top", "person", "organizationalPerson", "inetOrgPerson"}, "uid": {user.Username}, "cn": {user.DisplayName}, "sn": {user.DisplayName}}
		if user.Email != "" {
			values["mail"] = []string{user.Email}
		}
		if s.config.Compat == "ad" {
			values["objectClass"] = []string{"top", "person", "organizationalPerson", "user", "inetOrgPerson"}
			values["sAMAccountName"] = []string{user.Username}
			values["displayName"] = []string{user.DisplayName}
			values["userPrincipalName"] = []string{user.Username + "@" + strings.Join(dcLabels(s.config.BaseDN), ".")}
			values["memberOf"] = memberOf[user.Username]
		}
		result[dn] = values
	}
	for _, group := range snapshot.Groups {
		dn := "cn=" + escapeDN(group.Name) + ",ou=groups," + s.config.BaseDN
		values := attributes{"objectClass": {"top", "groupOfNames"}, "cn": {group.Name}}
		for _, username := range group.Members {
			values["member"] = append(values["member"], "uid="+escapeDN(username)+",ou=users,"+s.config.BaseDN)
		}
		for _, child := range group.Children {
			values["member"] = append(values["member"], "cn="+escapeDN(child)+",ou=groups,"+s.config.BaseDN)
		}
		if len(values["member"]) == 0 {
			values["member"] = []string{dn}
		}
		result[dn] = values
	}
	return result
}

func sendEntries(ctx context.Context, writer io.Writer, messageID int, entries directoryEntry, filter *filterNode, requested map[string]bool, limit int) error {
	count := 0
	dns := make([]string, 0, len(entries))
	for dn := range entries {
		dns = append(dns, dn)
	}
	sort.Strings(dns)
	for _, dn := range dns {
		if limit > 0 && count >= limit {
			break // stop matching as soon as the size limit is reached
		}
		if err := ctx.Err(); err != nil {
			return err // the search ran past its time limit
		}
		values := entries[dn]
		if !filter.match(values) {
			continue
		}
		var partial []byte
		for name, value := range values {
			if len(requested) > 0 && !requested["*"] && !requested[strings.ToLower(name)] {
				continue
			}
			var set []byte
			for _, item := range value {
				set = append(set, encodeElement(0x04, []byte(item))...)
			}
			partial = append(partial, encodeElement(0x30, append(encodeElement(0x04, []byte(name)), encodeElement(0x31, set)...))...)
		}
		body := append(encodeElement(0x04, []byte(dn)), encodeElement(0x30, partial)...)
		if err := writeMessage(writer, messageID, encodeElement(0x64, body)); err != nil {
			return err
		}
		count++
	}
	return nil
}

// matchFilter parses and evaluates a filter against one entry (used by tests).
func matchFilter(filter element, values attributes) bool {
	node, err := parseFilter(filter)
	return err == nil && node.match(values)
}

func attribute(values attributes, name string) ([]string, bool) {
	for key, value := range values {
		if strings.EqualFold(key, name) {
			return value, true
		}
	}
	return nil, false
}

func requestedAttributes(sequence element) map[string]bool {
	result := map[string]bool{}
	parts, err := children(sequence.value)
	if err != nil {
		return result
	}
	for _, part := range parts {
		result[strings.ToLower(string(part.value))] = true
	}
	return result
}

func inScope(dn, base string, scope int) bool {
	if scope == 0 {
		return dn == base
	}
	if scope == 1 {
		return strings.HasSuffix(dn, ","+base) && strings.Count(dn, ",") == strings.Count(base, ",")+1
	}
	return dn == base || strings.HasSuffix(dn, ","+base)
}

func firstDC(base string) string {
	first := strings.Split(base, ",")[0]
	return strings.TrimPrefix(first, "dc=")
}
func escapeDN(value string) string {
	replacer := strings.NewReplacer("\\", "\\5c", ",", "\\2c", "=", "\\3d", "+", "\\2b", "<", "\\3c", ">", "\\3e", ";", "\\3b", "\"", "\\22", "\x00", "\\00")
	escaped := replacer.Replace(value)
	// RFC 4514 2.4: a leading '#' or space, and a trailing space, are escaped too.
	if strings.HasPrefix(escaped, "#") {
		escaped = "\\23" + escaped[1:]
	} else if strings.HasPrefix(escaped, " ") {
		escaped = "\\20" + escaped[1:]
	}
	if strings.HasSuffix(escaped, " ") {
		escaped = escaped[:len(escaped)-1] + "\\20"
	}
	return escaped
}
func unescapeDN(value string) string {
	replacer := strings.NewReplacer("\\22", "\"", "\\23", "#", "\\20", " ", "\\00", "\x00", "\\2c", ",", "\\2C", ",", "\\3d", "=", "\\3D", "=", "\\2b", "+", "\\2B", "+", "\\3c", "<", "\\3C", "<", "\\3e", ">", "\\3E", ">", "\\3b", ";", "\\3B", ";", "\\5c", "\\", "\\5C", "\\")
	return replacer.Replace(value)
}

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

func readElement(reader *bufio.Reader) (element, error) { return readElementLimit(reader, 4*1024*1024) }

// readElementLimit reads one BER element of at most limit bytes. The buffer grows with the data actually received,
// so a short header announcing a large length does not reserve that memory.
func readElementLimit(reader *bufio.Reader, limit int) (element, error) {
	tag, err := reader.ReadByte()
	if err != nil {
		return element{}, err
	}
	length, err := readLength(reader)
	if err != nil {
		return element{}, err
	}
	if length < 0 || length > limit {
		return element{}, fmt.Errorf("invalid BER length")
	}
	var value bytes.Buffer
	if _, err = io.CopyN(&value, reader, int64(length)); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return element{}, err
	}
	return element{tag: tag, value: value.Bytes()}, nil
}

func readLength(reader *bufio.Reader) (int, error) {
	first, err := reader.ReadByte()
	if err != nil {
		return 0, err
	}
	if first&0x80 == 0 {
		return int(first), nil
	}
	count := int(first & 0x7f)
	if count == 0 || count > 4 {
		return 0, fmt.Errorf("unsupported BER length")
	}
	value := 0
	for index := 0; index < count; index++ {
		next, readErr := reader.ReadByte()
		if readErr != nil {
			return 0, readErr
		}
		value = value<<8 | int(next)
	}
	return value, nil
}

func children(value []byte) ([]element, error) {
	reader := bufio.NewReader(strings.NewReader(string(value)))
	var result []element
	for {
		if _, err := reader.Peek(1); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		item, err := readElement(reader)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, nil
}

func encodeElement(tag byte, value []byte) []byte {
	result := []byte{tag}
	result = append(result, encodeLength(len(value))...)
	return append(result, value...)
}
func encodeLength(length int) []byte {
	if length < 128 {
		return []byte{byte(length)}
	}
	buffer := make([]byte, 4)
	binary.BigEndian.PutUint32(buffer, uint32(length))
	index := 0
	for index < 3 && buffer[index] == 0 {
		index++
	}
	return append([]byte{0x80 | byte(4-index)}, buffer[index:]...)
}

// encodeInteger encodes a BER INTEGER (two's complement, minimal length). It is
// safe for every int, negative values included.
func encodeInteger(value int) []byte {
	if value == 0 {
		return []byte{0}
	}
	var output []byte
	for value != 0 && value != -1 {
		output = append([]byte{byte(value)}, output...)
		value >>= 8
	}
	if len(output) == 0 {
		return []byte{0xff} // value was -1
	}
	if value == 0 && output[0]&0x80 != 0 {
		output = append([]byte{0}, output...)
	} else if value == -1 && output[0]&0x80 == 0 {
		output = append([]byte{0xff}, output...)
	}
	return output
}

// decodeInteger decodes a BER INTEGER of at most four bytes as a signed value.
// Empty or longer values are malformed and yield -1, which every caller treats
// as invalid (message IDs, scopes, versions and sizes are never negative).
func decodeInteger(value []byte) int {
	if len(value) == 0 || len(value) > 4 {
		return -1
	}
	result := int(int8(value[0]))
	for _, item := range value[1:] {
		result = result<<8 | int(item)
	}
	return result
}

// ---- paged results (RFC 2696) and substring filters ----

const pagedResultsOID = "1.2.840.113556.1.4.319"

// parsePagedControl reads the Simple Paged Results request control, if any.
func parsePagedControl(controls []element) (present bool, size, offset int, err error) {
	for _, control := range controls {
		fields, cerr := children(control.value)
		if cerr != nil || len(fields) == 0 || string(fields[0].value) != pagedResultsOID {
			continue
		}
		value := fields[len(fields)-1]
		if value.tag != 0x04 {
			return true, 0, 0, fmt.Errorf("malformed paged results control")
		}
		inner, perr := children(value.value)
		if perr != nil || len(inner) != 1 {
			return true, 0, 0, fmt.Errorf("malformed paged results control")
		}
		seq, serr := children(inner[0].value)
		if serr != nil || len(seq) != 2 || seq[0].tag != 0x02 {
			return true, 0, 0, fmt.Errorf("malformed paged results control")
		}
		size = decodeInteger(seq[0].value)
		if size < 1 {
			return true, 0, 0, fmt.Errorf("page size must be positive")
		}
		if cookie := string(seq[1].value); cookie != "" {
			if _, serr := fmt.Sscanf(cookie, "o:%d", &offset); serr != nil || offset < 0 {
				return true, 0, 0, fmt.Errorf("invalid paging cookie")
			}
		}
		return true, size, offset, nil
	}
	return false, 0, 0, nil
}

func pagedResponseControl(total int, cookie string) []byte {
	value := encodeElement(0x30, append(encodeElement(0x02, encodeInteger(total)), encodeElement(0x04, []byte(cookie))...))
	control := encodeElement(0x30, append(encodeElement(0x04, []byte(pagedResultsOID)), encodeElement(0x04, value)...))
	return encodeElement(0xa0, control)
}

func writeMessageControls(writer io.Writer, messageID int, operation, controls []byte) error {
	body := append(encodeElement(0x02, encodeInteger(messageID)), operation...)
	_, err := writer.Write(encodeElement(0x30, append(body, controls...)))
	return err
}

func dcLabels(base string) []string {
	var out []string
	for _, rdn := range strings.Split(base, ",") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rdn)), "dc=") {
			out = append(out, strings.TrimSpace(rdn)[3:])
		}
	}
	if len(out) == 0 {
		out = []string{"local"}
	}
	return out
}

// effectiveMemberOf maps each username to the DNs of every group it belongs to,
// directly or through nesting.
func effectiveMemberOf(snapshot domain.DirectorySnapshot, base string) map[string][]string {
	parents := map[string][]string{} // child group name -> parent group names
	for _, g := range snapshot.Groups {
		for _, child := range g.Children {
			parents[child] = append(parents[child], g.Name)
		}
	}
	result := map[string][]string{}
	for _, g := range snapshot.Groups {
		for _, username := range g.Members {
			seen, queue := map[string]bool{}, []string{g.Name}
			for len(queue) > 0 {
				name := queue[0]
				queue = queue[1:]
				if seen[name] {
					continue
				}
				seen[name] = true
				queue = append(queue, parents[name]...)
			}
			for name := range seen {
				result[username] = append(result[username], "cn="+escapeDN(name)+",ou=groups,"+base)
			}
		}
	}
	for u := range result {
		sort.Strings(result[u])
	}
	return result
}

// restrictAttributes keeps only the allowed attributes of every entry. It runs
// before filtering, so an anonymous client cannot probe hidden attributes with a
// search filter either.
func restrictAttributes(entries directoryEntry, allowed []string) directoryEntry {
	keep := map[string]bool{}
	for _, a := range allowed {
		keep[strings.ToLower(a)] = true
	}
	out := directoryEntry{}
	for dn, values := range entries {
		limited := attributes{}
		for name, v := range values {
			if keep[strings.ToLower(name)] {
				limited[name] = v
			}
		}
		out[dn] = limited
	}
	return out
}
