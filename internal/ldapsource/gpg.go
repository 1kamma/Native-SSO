package ldapsource

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
	"nativesso/internal/domain"
	"nativesso/internal/pgp"
	"nativesso/internal/safehttp"
)

// GPGLDAP is a one-off connection to a directory for publishing OpenPGP keys. The credentials are used for the
// request that carries them and are never stored.
type GPGLDAP struct {
	URL                string
	StartTLS           bool
	InsecureSkipVerify bool
	CAPEM              string
	BindDN, Password   string
	// OIDBase is the object identifier arc the schema is installed under, without a trailing dot.
	OIDBase string
}

// DefaultGPGOIDBase is the experimental arc OpenLDAP reserves for local testing. Use your organisation's own
// enterprise number in production.
const DefaultGPGOIDBase = "1.3.6.1.4.1.4203.666.11"

// Schema element names.
const (
	GPGClassKey    = "nssoPgpKeyInfo"   // a directory entry that is a key (structural)
	GPGClassHolder = "nssoPgpKeyHolder" // added to an existing entry, such as a person (auxiliary)
	attrFPR        = "nssoPgpFingerprint"
	attrKeyID      = "nssoPgpKeyId"
	attrUID        = "nssoPgpUserId"
	attrAlgo       = "nssoPgpAlgorithm"
	attrRevoked    = "nssoPgpRevoked"
	attrKey        = "nssoPgpKey"
)

var oidBase = regexp.MustCompile(`^[0-9]+(\.[0-9]+){3,}$`)

// GPGSchemaDefinitions returns the RFC 4512 attribute type and object class descriptions.
func GPGSchemaDefinitions(base string) (attributes, classes []string, err error) {
	if base == "" {
		base = DefaultGPGOIDBase
	}
	if !oidBase.MatchString(base) {
		return nil, nil, fmt.Errorf("%q is not a dotted object identifier such as 1.3.6.1.4.1.99999.1", base)
	}
	const ia5, dirString, boolean = "1.3.6.1.4.1.1466.115.121.1.26", "1.3.6.1.4.1.1466.115.121.1.15", "1.3.6.1.4.1.1466.115.121.1.7"
	attributes = []string{
		fmt.Sprintf("( %s.1.1 NAME '%s' DESC 'OpenPGP key fingerprint, upper-case hex' EQUALITY caseIgnoreIA5Match SUBSTR caseIgnoreIA5SubstringsMatch SYNTAX %s )", base, attrFPR, ia5),
		fmt.Sprintf("( %s.1.2 NAME '%s' DESC 'OpenPGP long key id, upper-case hex' EQUALITY caseIgnoreIA5Match SUBSTR caseIgnoreIA5SubstringsMatch SYNTAX %s )", base, attrKeyID, ia5),
		fmt.Sprintf("( %s.1.3 NAME '%s' DESC 'OpenPGP user id (name and email)' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX %s )", base, attrUID, dirString),
		fmt.Sprintf("( %s.1.4 NAME '%s' DESC 'OpenPGP key algorithm and size' EQUALITY caseIgnoreMatch SYNTAX %s SINGLE-VALUE )", base, attrAlgo, dirString),
		fmt.Sprintf("( %s.1.5 NAME '%s' DESC 'whether the OpenPGP key is revoked' EQUALITY booleanMatch SYNTAX %s SINGLE-VALUE )", base, attrRevoked, boolean),
		fmt.Sprintf("( %s.1.6 NAME '%s' DESC 'ASCII-armored OpenPGP public key' SYNTAX %s )", base, attrKey, dirString),
	}
	classes = []string{
		fmt.Sprintf("( %s.2.1 NAME '%s' DESC 'An OpenPGP public key' SUP top STRUCTURAL MUST ( %s $ %s ) MAY ( %s $ %s $ %s $ %s $ description ) )", base, GPGClassKey, attrFPR, attrKey, attrKeyID, attrUID, attrAlgo, attrRevoked),
		fmt.Sprintf("( %s.2.2 NAME '%s' DESC 'OpenPGP public keys attached to an entry' SUP top AUXILIARY MAY ( %s $ %s $ %s $ %s $ %s $ %s ) )", base, GPGClassHolder, attrFPR, attrKeyID, attrUID, attrAlgo, attrRevoked, attrKey),
	}
	return attributes, classes, nil
}

func (c GPGLDAP) connect() (*ldap.Conn, error) {
	parsed, err := url.Parse(strings.TrimSpace(c.URL))
	if err != nil || parsed.Host == "" && parsed.Scheme != "ldapi" {
		return nil, fmt.Errorf("the LDAP address must look like ldaps://ldap.example.org")
	}
	if parsed.Scheme != "ldap" && parsed.Scheme != "ldaps" && parsed.Scheme != "ldapi" {
		return nil, fmt.Errorf("the LDAP address must start with ldaps://, ldap:// or ldapi://")
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if strings.TrimSpace(c.CAPEM) != "" && !roots.AppendCertsFromPEM([]byte(c.CAPEM)) {
		return nil, fmt.Errorf("the CA certificate is not valid PEM")
	}
	if c.InsecureSkipVerify || (parsed.Scheme == "ldap" && !c.StartTLS) || (parsed.Scheme == "ldaps" && c.StartTLS) {
		return nil, fmt.Errorf("use verified LDAPS or LDAP with StartTLS")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), RootCAs: roots}
	conn, err := ldap.DialURL(c.URL, ldap.DialWithDialer(safehttp.ConnectorDialer(10*time.Second)), ldap.DialWithTLSConfig(tlsConfig))
	if err != nil {
		return nil, fmt.Errorf("connecting to the directory: %w", err)
	}
	conn.SetTimeout(30 * time.Second)
	if c.StartTLS {
		if err = conn.StartTLS(tlsConfig); err != nil {
			conn.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	switch {
	case c.BindDN != "":
		if err = conn.Bind(c.BindDN, c.Password); err != nil {
			conn.Close()
			return nil, fmt.Errorf("bind as the given account failed: %w", err)
		}
	case parsed.Scheme == "ldapi":
		if err = conn.ExternalBind(); err != nil {
			conn.Close()
			return nil, fmt.Errorf("SASL EXTERNAL bind failed: %w", err)
		}
	}
	return conn, nil
}

// SchemaState tells which of the key schema's names a directory already knows.
type SchemaState struct {
	Present, Missing []string
	Complete         bool
	Subschema        string
}

func schemaNames() []string {
	return []string{attrFPR, attrKeyID, attrUID, attrAlgo, attrRevoked, attrKey, GPGClassKey, GPGClassHolder}
}

func readSchemaState(conn *ldap.Conn) (SchemaState, error) {
	var state SchemaState
	root, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", []string{"subschemaSubentry"}, nil))
	state.Subschema = "cn=subschema"
	if err == nil && len(root.Entries) == 1 {
		if v := attrValue(root.Entries[0], "subschemaSubentry"); v != "" {
			state.Subschema = v
		}
	}
	sub, err := conn.Search(ldap.NewSearchRequest(state.Subschema, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", []string{"attributeTypes", "objectClasses"}, nil))
	if err != nil {
		return state, fmt.Errorf("reading the directory schema: %w", err)
	}
	if len(sub.Entries) != 1 {
		return state, fmt.Errorf("the directory did not return its schema entry")
	}
	var known strings.Builder
	for _, name := range []string{"attributeTypes", "objectClasses"} {
		for _, v := range attrValues(sub.Entries[0], name) {
			known.WriteString(strings.ToLower(v))
			known.WriteByte('\n')
		}
	}
	text := known.String()
	for _, name := range schemaNames() {
		if strings.Contains(text, "name '"+strings.ToLower(name)+"'") || strings.Contains(text, "name ( '"+strings.ToLower(name)+"'") {
			state.Present = append(state.Present, name)
		} else {
			state.Missing = append(state.Missing, name)
		}
	}
	state.Complete = len(state.Missing) == 0
	return state, nil
}

// TestGPGConnection connects, binds, and reports whether the key schema is installed.
func TestGPGConnection(c GPGLDAP) (SchemaState, error) {
	conn, err := c.connect()
	if err != nil {
		return SchemaState{}, err
	}
	defer conn.Close()
	return readSchemaState(conn)
}

// InstallGPGSchema adds the key attribute types and object classes. style is "openldap" (a new schema entry under
// cn=schema,cn=config, which needs an account allowed to write cn=config, or ldapi:// with SASL EXTERNAL as root) or
// "subschema" (an LDAP modify of the subschema entry, as 389 Directory Server and ApacheDS accept). It does nothing
// when the schema is already complete, and refuses a half-installed schema rather than guess.
func InstallGPGSchema(c GPGLDAP, style string) (string, error) {
	attributes, classes, err := GPGSchemaDefinitions(c.OIDBase)
	if err != nil {
		return "", err
	}
	conn, err := c.connect()
	if err != nil {
		return "", err
	}
	defer conn.Close()
	state, err := readSchemaState(conn)
	if err != nil {
		return "", err
	}
	if state.Complete {
		return "The key schema is already installed; nothing changed.", nil
	}
	if len(state.Present) > 0 {
		return "", fmt.Errorf("the schema is only partly installed (present: %s; missing: %s); remove or complete it by hand", strings.Join(state.Present, ", "), strings.Join(state.Missing, ", "))
	}
	switch style {
	case "openldap":
		req := ldap.NewAddRequest("cn=nsso-pgp,cn=schema,cn=config", nil)
		req.Attribute("objectClass", []string{"olcSchemaConfig"})
		req.Attribute("cn", []string{"nsso-pgp"})
		req.Attribute("olcAttributeTypes", attributes)
		req.Attribute("olcObjectClasses", classes)
		if err = conn.Add(req); err != nil {
			return "", fmt.Errorf("adding the schema to cn=config failed (the account must be allowed to write cn=config; with a local OpenLDAP use ldapi:// with root): %w", err)
		}
	case "subschema":
		req := ldap.NewModifyRequest(state.Subschema, nil)
		req.Add("attributeTypes", attributes)
		if err = conn.Modify(req); err != nil {
			return "", fmt.Errorf("adding attribute types failed: %w", err)
		}
		req = ldap.NewModifyRequest(state.Subschema, nil)
		req.Add("objectClasses", classes)
		if err = conn.Modify(req); err != nil {
			return "", fmt.Errorf("adding object classes failed (attribute types were added): %w", err)
		}
	default:
		return "", fmt.Errorf("unknown schema style %q", style)
	}
	return fmt.Sprintf("Installed %d attribute types and %d object classes.", len(attributes), len(classes)), nil
}

// GPGPublish says where keys go: as their own entries below ContainerDN, or onto the existing entry TargetDN.
type GPGPublish struct {
	ContainerDN, TargetDN string
}

// GPGPublishResult is the outcome for one key.
type GPGPublishResult struct {
	Fingerprint, DN, Action string
	Err                     error
}

func keyAttributes(k domain.GPGKey) map[string][]string {
	revoked := "FALSE"
	if k.Revoked {
		revoked = "TRUE"
	}
	return map[string][]string{attrFPR: {k.Fingerprint}, attrKeyID: {k.KeyID}, attrUID: append([]string(nil), k.UIDs...), attrAlgo: {fmt.Sprintf("%s %d", k.Algo, k.Bits)}, attrRevoked: {revoked}, attrKey: {k.Armor}}
}

// PublishGPGKeys writes keys to the directory. The schema must be installed first. Publishing a key that is
// already there updates it.
func PublishGPGKeys(c GPGLDAP, target GPGPublish, keys []domain.GPGKey) ([]GPGPublishResult, error) {
	if (target.ContainerDN == "") == (target.TargetDN == "") {
		return nil, fmt.Errorf("give either a container DN for new key entries or the DN of an existing entry, not both")
	}
	dn := target.ContainerDN + target.TargetDN
	if _, err := ldap.ParseDN(dn); err != nil {
		return nil, fmt.Errorf("%q is not a valid DN: %w", dn, err)
	}
	conn, err := c.connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state, err := readSchemaState(conn)
	if err != nil {
		return nil, err
	}
	if !state.Complete {
		return nil, fmt.Errorf("the key schema is not installed in this directory (missing: %s); install it first", strings.Join(state.Missing, ", "))
	}
	var out []GPGPublishResult
	for _, k := range keys {
		r := GPGPublishResult{Fingerprint: k.Fingerprint}
		if target.ContainerDN != "" {
			r.DN, r.Action, r.Err = publishEntry(conn, target.ContainerDN, k)
		} else {
			r.DN, r.Action, r.Err = publishAttach(conn, target.TargetDN, k)
		}
		out = append(out, r)
	}
	return out, nil
}

func publishEntry(conn *ldap.Conn, container string, k domain.GPGKey) (string, string, error) {
	dn := attrFPR + "=" + k.Fingerprint + "," + container
	attrs := keyAttributes(k)
	req := ldap.NewAddRequest(dn, nil)
	req.Attribute("objectClass", []string{"top", GPGClassKey})
	for name, values := range attrs {
		req.Attribute(name, values)
	}
	err := conn.Add(req)
	if err == nil {
		return dn, "created", nil
	}
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultEntryAlreadyExists) {
		return dn, "", err
	}
	mod := ldap.NewModifyRequest(dn, nil)
	for name, values := range attrs {
		mod.Replace(name, values)
	}
	if err = conn.Modify(mod); err != nil {
		return dn, "", err
	}
	return dn, "updated", nil
}

func publishAttach(conn *ldap.Conn, dn string, k domain.GPGKey) (string, string, error) {
	res, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", []string{"objectClass", attrKey, attrFPR, attrKeyID, attrUID}, nil))
	if err != nil {
		return dn, "", err
	}
	if len(res.Entries) != 1 {
		return dn, "", errors.New("entry not found")
	}
	entry := res.Entries[0]
	mod := ldap.NewModifyRequest(dn, nil)
	hasClass := false
	for _, c := range attrValues(entry, "objectClass") {
		if strings.EqualFold(c, GPGClassHolder) {
			hasClass = true
		}
	}
	if !hasClass {
		mod.Add("objectClass", []string{GPGClassHolder})
	}
	action := "attached"
	// Remove what this entry holds for the same key (matched by fingerprint), then add the current values.
	var oldKeys []string
	for _, v := range attrValues(entry, attrKey) {
		if infos, err := pgp.Parse(v); err == nil && len(infos) == 1 && strings.EqualFold(infos[0].Fingerprint, k.Fingerprint) {
			oldKeys = append(oldKeys, v)
		}
	}
	if len(oldKeys) > 0 {
		action = "updated"
		mod.Delete(attrKey, oldKeys)
	}
	have := func(name, value string) bool {
		for _, v := range attrValues(entry, name) {
			if strings.EqualFold(v, value) {
				return true
			}
		}
		return false
	}
	attrs := keyAttributes(k)
	mod.Add(attrKey, attrs[attrKey])
	if !have(attrFPR, k.Fingerprint) {
		mod.Add(attrFPR, attrs[attrFPR])
	}
	if !have(attrKeyID, k.KeyID) {
		mod.Add(attrKeyID, attrs[attrKeyID])
	}
	var newUIDs []string
	for _, u := range k.UIDs {
		if !have(attrUID, u) {
			newUIDs = append(newUIDs, u)
		}
	}
	if len(newUIDs) > 0 {
		mod.Add(attrUID, newUIDs)
	}
	// algorithm and revoked flag are single-valued, so they describe the entry's most recently published key
	mod.Replace(attrAlgo, attrs[attrAlgo])
	mod.Replace(attrRevoked, attrs[attrRevoked])
	if err = conn.Modify(mod); err != nil {
		return dn, "", err
	}
	return dn, action, nil
}
