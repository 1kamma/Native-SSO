package ldapsource

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode/utf16"

	ldap "github.com/go-ldap/ldap/v3"
	"nativesso/internal/domain"
)

type Inspection struct {
	UserCount int
	GroupCount int
	UserSamples []string
	GroupSamples []string
}

func Validate(source domain.LDAPSource) error {
	if source.SyncIntervalMinutes != 0 && (source.SyncIntervalMinutes < 5 || source.SyncIntervalMinutes > 10080) { return fmt.Errorf("LDAP sync interval must be 0 or between 5 and 10080 minutes") }
	parsed, err := url.Parse(strings.TrimSpace(source.URL))
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "ldap" && parsed.Scheme != "ldaps") { return fmt.Errorf("URL must use ldap:// or ldaps:// and include a host") }
	if parsed.Scheme == "ldaps" && source.StartTLS { return fmt.Errorf("StartTLS cannot be combined with an ldaps:// URL") }
	ip := net.ParseIP(parsed.Hostname())
	loopback := strings.EqualFold(parsed.Hostname(), "localhost") || (ip != nil && ip.IsLoopback())
	if parsed.Scheme == "ldap" && !source.StartTLS && !loopback { return fmt.Errorf("external LDAP outside loopback requires LDAPS or StartTLS") }
	for label, value := range map[string]string{"base DN": source.BaseDN, "user base DN": source.UserBaseDN, "group base DN": source.GroupBaseDN, "user filter": source.UserFilter, "group filter": source.GroupFilter, "username attribute": source.UsernameAttr, "group name attribute": source.GroupNameAttr, "group member attribute": source.GroupMemberAttr} {
		if strings.TrimSpace(value) == "" { return fmt.Errorf("%s is required", label) }
	}
	if (source.BindDN == "") != (source.BindPassword == "") { return fmt.Errorf("bind DN and password must be configured together, or both left empty for anonymous search") }
	switch source.PasswordWrite {
	case "", domain.LDAPPasswordModify:
	case domain.LDAPPasswordAD:
		if parsed.Scheme != "ldaps" && !source.StartTLS { return fmt.Errorf("Active Directory password write-back requires LDAPS or StartTLS") }
	default:
		return fmt.Errorf("unknown password write-back mode %q", source.PasswordWrite)
	}
	if (source.WriteProfile || source.PasswordWrite != "" || source.WriteGroups || source.Provision.CreateUsers || source.Provision.CreateGroups) && source.BindDN == "" { return fmt.Errorf("write-back requires a bind DN with write access to the directory") }
	return ValidateProvisioning(source)
}

func Inspect(source domain.LDAPSource) (Inspection, error) {
	snapshot, err := Fetch(source)
	if err != nil { return Inspection{}, err }
	result := Inspection{UserCount: len(snapshot.Users), GroupCount: len(snapshot.Groups)}
	for _, user := range snapshot.Users { if len(result.UserSamples) == 5 { break }; result.UserSamples = append(result.UserSamples, user.Username) }
	for _, group := range snapshot.Groups { if len(result.GroupSamples) == 5 { break }; result.GroupSamples = append(result.GroupSamples, group.Name) }
	return result, nil
}

func Fetch(source domain.LDAPSource) (domain.ExternalLDAPSnapshot, error) {
	if err := Validate(source); err != nil { return domain.ExternalLDAPSnapshot{}, err }
	connection, err := connect(source)
	if err != nil { return domain.ExternalLDAPSnapshot{}, err }
	defer connection.Close()
	users, err := search(connection, source.UserBaseDN, source.UserFilter, []string{source.UsernameAttr, source.EmailAttr, source.DisplayNameAttr})
	if err != nil { return domain.ExternalLDAPSnapshot{}, fmt.Errorf("user search failed: %w", err) }
	groups, err := search(connection, source.GroupBaseDN, source.GroupFilter, []string{source.GroupNameAttr, source.GroupMemberAttr, "member", "uniqueMember", "memberUid"})
	if err != nil { return domain.ExternalLDAPSnapshot{}, fmt.Errorf("group search failed: %w", err) }
	result := domain.ExternalLDAPSnapshot{}
	for _, entry := range users.Entries {
		username := strings.TrimSpace(entry.GetAttributeValue(source.UsernameAttr)); if username == "" { continue }
		display := strings.TrimSpace(entry.GetAttributeValue(source.DisplayNameAttr)); if display == "" { display = username }
		result.Users = append(result.Users, domain.ExternalLDAPUser{DN: entry.DN, Username: username, Email: strings.TrimSpace(entry.GetAttributeValue(source.EmailAttr)), DisplayName: display})
	}
	for _, entry := range groups.Entries {
		name := strings.TrimSpace(entry.GetAttributeValue(source.GroupNameAttr)); if name == "" { continue }
		result.Groups = append(result.Groups, domain.ExternalLDAPGroup{DN: entry.DN, Name: name, Members: groupMembers(entry, source.GroupMemberAttr)})
	}
	return result, nil
}

func Authenticate(source domain.LDAPSource, username, password string) error {
	if password == "" { return fmt.Errorf("empty LDAP passwords are not accepted") }
	if err := Validate(source); err != nil { return err }
	connection, err := connect(source)
	if err != nil { return err }
	defer connection.Close()
	dn, err := userDN(connection, source, username)
	if err != nil { return err }
	if err = connection.Bind(dn, password); err != nil { return fmt.Errorf("LDAP user bind failed: %w", err) }
	return nil
}

// userDN finds the one entry for username under the source's user base and filter.
func userDN(connection *ldap.Conn, source domain.LDAPSource, username string) (string, error) {
	filter := fmt.Sprintf("(&%s(%s=%s))", source.UserFilter, source.UsernameAttr, ldap.EscapeFilter(username))
	request := ldap.NewSearchRequest(source.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, filter, []string{source.UsernameAttr}, nil)
	result, err := connection.Search(request)
	if err != nil { return "", fmt.Errorf("LDAP user lookup failed: %w", err) }
	if len(result.Entries) != 1 { return "", fmt.Errorf("LDAP user lookup did not return exactly one entry") }
	return result.Entries[0].DN, nil
}

// SetPassword writes a new password for username to the directory with the
// source's bind account, using the source's password write-back mode. The
// directory applies its own password policy and may refuse the value.
func SetPassword(source domain.LDAPSource, username, newPassword string) error {
	if source.PasswordWrite == "" { return fmt.Errorf("password write-back is disabled for this source") }
	if newPassword == "" { return fmt.Errorf("empty LDAP passwords are not accepted") }
	if err := Validate(source); err != nil { return err }
	connection, err := connect(source)
	if err != nil { return err }
	defer connection.Close()
	dn, err := userDN(connection, source, username)
	if err != nil { return err }
	switch source.PasswordWrite {
	case domain.LDAPPasswordModify:
		if _, err = connection.PasswordModify(ldap.NewPasswordModifyRequest(dn, "", newPassword)); err != nil { return fmt.Errorf("LDAP password modify failed: %w", err) }
	case domain.LDAPPasswordAD:
		request := ldap.NewModifyRequest(dn, nil)
		request.Replace("unicodePwd", []string{adPassword(newPassword)})
		if err = connection.Modify(request); err != nil { return fmt.Errorf("Active Directory password change failed: %w", err) }
	}
	return nil
}

// adPassword encodes a password the way Active Directory expects unicodePwd:
// the value in double quotes, as UTF-16 little-endian.
func adPassword(value string) string {
	units := utf16.Encode([]rune(`"` + value + `"`))
	encoded := make([]byte, 2*len(units))
	for i, unit := range units { encoded[2*i], encoded[2*i+1] = byte(unit), byte(unit>>8) }
	return string(encoded)
}

// ProfileChange lists the profile fields to write; nil fields are left alone.
type ProfileChange struct {
	Email       *string
	DisplayName *string
}

// UpdateProfile writes a user's changed email and display name to the
// directory with the source's bind account. An empty email removes the
// attribute. Fields whose attribute the source does not map are refused.
func UpdateProfile(source domain.LDAPSource, username string, change ProfileChange) error {
	if !source.WriteProfile { return fmt.Errorf("profile write-back is disabled for this source") }
	if err := Validate(source); err != nil { return err }
	request := ldap.NewModifyRequest("", nil)
	if change.Email != nil {
		attribute := strings.TrimSpace(source.EmailAttr)
		if attribute == "" { return fmt.Errorf("this source has no email attribute to write") }
		if *change.Email == "" { request.Replace(attribute, []string{}) } else { request.Replace(attribute, []string{*change.Email}) }
	}
	if change.DisplayName != nil {
		attribute := strings.TrimSpace(source.DisplayNameAttr)
		if attribute == "" { return fmt.Errorf("this source has no display-name attribute to write") }
		if *change.DisplayName == "" { return fmt.Errorf("display name is required") }
		request.Replace(attribute, []string{*change.DisplayName})
	}
	if len(request.Changes) == 0 { return nil }
	connection, err := connect(source)
	if err != nil { return err }
	defer connection.Close()
	if request.DN, err = userDN(connection, source, username); err != nil { return err }
	if err = connection.Modify(request); err != nil { return fmt.Errorf("LDAP modify failed: %w", err) }
	return nil
}

func connect(source domain.LDAPSource) (*ldap.Conn, error) {
	parsed, _ := url.Parse(source.URL)
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil { roots = x509.NewCertPool() }
	if strings.TrimSpace(source.CAPEM) != "" && !roots.AppendCertsFromPEM([]byte(source.CAPEM)) { return nil, fmt.Errorf("custom CA bundle does not contain a valid PEM certificate") }
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), RootCAs: roots}
	connection, err := ldap.DialURL(source.URL, ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}), ldap.DialWithTLSConfig(tlsConfig))
	if err != nil { return nil, fmt.Errorf("connect or verify LDAP TLS certificate: %w", err) }
	connection.SetTimeout(20 * time.Second)
	if source.StartTLS {
		if err = connection.StartTLS(tlsConfig); err != nil { connection.Close(); return nil, fmt.Errorf("StartTLS or certificate verification failed: %w", err) }
	}
	if source.BindDN != "" {
		if err = connection.Bind(source.BindDN, source.BindPassword); err != nil { connection.Close(); return nil, fmt.Errorf("LDAP bind failed: %w", err) }
	}
	return connection, nil
}

func search(connection *ldap.Conn, baseDN, filter string, attributes []string) (*ldap.SearchResult, error) {
	clean := make([]string, 0, len(attributes))
	seen := map[string]bool{}
	for _, attribute := range attributes { attribute = strings.TrimSpace(attribute); if attribute != "" && !seen[attribute] { seen[attribute] = true; clean = append(clean, attribute) } }
	request := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 20, false, filter, clean, nil)
	return connection.SearchWithPaging(request, 500)
}

// groupMembers merges every membership attribute of a group entry: the
// configured one plus member (groupOfNames), uniqueMember and memberUid
// (posixGroup), so one source can mix group types. Values that match no user
// or group are ignored when the directory is synchronized.
func groupMembers(entry *ldap.Entry, configured string) []string {
	var members []string
	seen := map[string]bool{}
	for _, attribute := range []string{configured, "member", "uniqueMember", "memberUid"} {
		if strings.TrimSpace(attribute) == "" { continue }
		for _, value := range attrValues(entry, attribute) {
			if key := strings.ToLower(value); !seen[key] { seen[key] = true; members = append(members, value) }
		}
	}
	return members
}
