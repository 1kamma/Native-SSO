// Package testldap is a small in-memory LDAP server for tests. It supports
// simple bind, search with equality and AND filters, modify, and the RFC 3062
// Password Modify extended operation, which is enough to exercise directory
// synchronization and write-back without an external server.
package testldap

import (
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
)

const passwordModifyOID = "1.3.6.1.4.1.4203.1.11.1"

// Server holds the directory. Entries map a DN to its attributes; attribute
// names are matched case-insensitively. A bound DN listed in Writers may
// modify entries and passwords; anyone else gets insufficientAccessRights.
type Server struct {
	URL     string
	mu      sync.Mutex
	entries map[string]map[string][]string
	writers map[string]bool
	listener net.Listener
}

// Start serves on a loopback port; tlsConfig selects ldaps:// when not nil.
func Start(t *testing.T, tlsConfig *tls.Config) *Server {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	scheme := "ldap"
	if tlsConfig != nil { listener, scheme = tls.NewListener(listener, tlsConfig), "ldaps" }
	s := &Server{URL: scheme + "://" + listener.Addr().String(), entries: map[string]map[string][]string{}, writers: map[string]bool{}, listener: listener}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil { return }
			go s.serve(connection)
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return s
}

// Add stores an entry. Use the userPassword attribute for bind passwords.
func (s *Server) Add(dn string, attributes map[string][]string, writer bool) {
	s.mu.Lock(); defer s.mu.Unlock()
	clean := map[string][]string{}
	for name, values := range attributes { clean[strings.ToLower(name)] = append([]string(nil), values...) }
	s.entries[strings.ToLower(dn)] = clean
	if writer { s.writers[strings.ToLower(dn)] = true }
}

// Has reports whether an entry exists.
func (s *Server) Has(dn string) bool {
	s.mu.Lock(); defer s.mu.Unlock()
	_, ok := s.entries[strings.ToLower(dn)]
	return ok
}

// Get returns an attribute's current values.
func (s *Server) Get(dn, attribute string) []string {
	s.mu.Lock(); defer s.mu.Unlock()
	return append([]string(nil), s.entries[strings.ToLower(dn)][strings.ToLower(attribute)]...)
}

func (s *Server) serve(connection net.Conn) {
	defer connection.Close()
	bound := ""
	for {
		packet, err := ber.ReadPacket(connection)
		if err != nil || len(packet.Children) < 2 { return }
		id := packet.Children[0].Value.(int64)
		op := packet.Children[1]
		switch op.Tag {
		case 0: // bind
			dn, password := str(op.Children[1]), str(op.Children[2])
			code := 49
			s.mu.Lock()
			if entry, ok := s.entries[strings.ToLower(dn)]; ok && len(entry["userpassword"]) > 0 && entry["userpassword"][0] == password { code = 0 }
			s.mu.Unlock()
			if code == 0 { bound = strings.ToLower(dn) } else { bound = "" }
			write(connection, id, result(1, code))
		case 2: // unbind
			return
		case 3: // search
			s.search(connection, id, op)
		case 6: // modify
			write(connection, id, result(7, s.modify(bound, op)))
		case 8: // add
			write(connection, id, result(9, s.add(bound, op)))
		case 23: // extended
			write(connection, id, result(24, s.extended(bound, op)))
		default:
			write(connection, id, result(1, 53))
		}
	}
}

func (s *Server) search(connection net.Conn, id int64, op *ber.Packet) {
	base := strings.ToLower(str(op.Children[0]))
	scope, _ := op.Children[1].Value.(int64)
	var conditions [][2]string
	equalities(op.Children[6], &conditions)
	s.mu.Lock()
	var matches []*ber.Packet
	for dn, entry := range s.entries {
		if scope == 0 && dn != base { continue }
		if dn != base && !strings.HasSuffix(dn, ","+base) { continue }
		if !matchAll(entry, conditions) { continue }
		response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
		response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, ""))
		attributes := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		for name, values := range entry {
			if name == "userpassword" || name == "unicodepwd" { continue }
			attribute := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
			for _, value := range values { set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "")) }
			attribute.AppendChild(set)
			attributes.AppendChild(attribute)
		}
		response.AppendChild(attributes)
		matches = append(matches, response)
	}
	s.mu.Unlock()
	for _, match := range matches { write(connection, id, match) }
	write(connection, id, result(5, 0))
}

func (s *Server) modify(bound string, op *ber.Packet) int {
	s.mu.Lock(); defer s.mu.Unlock()
	if !s.writers[bound] { return 50 }
	entry, ok := s.entries[strings.ToLower(str(op.Children[0]))]
	if !ok { return 32 }
	for _, change := range op.Children[1].Children {
		operation := change.Children[0].Value.(int64)
		name := strings.ToLower(str(change.Children[1].Children[0]))
		var values []string
		for _, value := range change.Children[1].Children[1].Children { values = append(values, str(value)) }
		switch operation {
		case 0: entry[name] = append(entry[name], values...)
		case 1:
			if len(values) == 0 { delete(entry, name); break }
			var kept []string
			for _, have := range entry[name] {
				drop := false
				for _, value := range values { if strings.EqualFold(have, value) { drop = true } }
				if !drop { kept = append(kept, have) }
			}
			if len(kept) == 0 { delete(entry, name) } else { entry[name] = kept }
		case 2: if len(values) == 0 { delete(entry, name) } else { entry[name] = values }
		}
	}
	return 0
}

// add creates an entry; the parent need not exist. Writers only.
func (s *Server) add(bound string, op *ber.Packet) int {
	s.mu.Lock(); defer s.mu.Unlock()
	if !s.writers[bound] { return 50 }
	dn := strings.ToLower(str(op.Children[0]))
	if _, ok := s.entries[dn]; ok { return 68 }
	entry := map[string][]string{}
	for _, attribute := range op.Children[1].Children {
		name := strings.ToLower(str(attribute.Children[0]))
		for _, value := range attribute.Children[1].Children { entry[name] = append(entry[name], str(value)) }
	}
	s.entries[dn] = entry
	return 0
}

func (s *Server) extended(bound string, op *ber.Packet) int {
	if len(op.Children) < 2 || str(op.Children[0]) != passwordModifyOID { return 2 }
	value := ber.DecodePacket(op.Children[1].Data.Bytes())
	var target, password string
	for _, field := range value.Children {
		switch field.Tag {
		case 0: target = field.Data.String()
		case 2: password = field.Data.String()
		}
	}
	s.mu.Lock(); defer s.mu.Unlock()
	if !s.writers[bound] { return 50 }
	entry, ok := s.entries[strings.ToLower(target)]
	if !ok { return 32 }
	entry["userpassword"] = []string{password}
	return 0
}

func equalities(filter *ber.Packet, out *[][2]string) {
	switch filter.Tag {
	case 0:
		for _, child := range filter.Children { equalities(child, out) }
	case 3:
		*out = append(*out, [2]string{strings.ToLower(str(filter.Children[0])), str(filter.Children[1])})
	case 7: // presence
		*out = append(*out, [2]string{strings.ToLower(filter.Data.String()), "*"})
	}
}

func matchAll(entry map[string][]string, conditions [][2]string) bool {
	for _, condition := range conditions {
		found := false
		if condition[1] == "*" { if len(entry[condition[0]]) == 0 { return false }; continue }
		for _, value := range entry[condition[0]] { if strings.EqualFold(value, condition[1]) { found = true } }
		if !found { return false }
	}
	return true
}

func str(packet *ber.Packet) string {
	if value, ok := packet.Value.(string); ok { return value }
	return packet.Data.String()
}

func result(tag ber.Tag, code int) *ber.Packet {
	response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	return response
}

func write(connection net.Conn, id int64, op *ber.Packet) {
	message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	message.AppendChild(op)
	_, _ = connection.Write(message.Bytes())
}
