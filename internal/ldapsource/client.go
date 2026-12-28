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

	ber "github.com/go-asn1-ber/asn1-ber"
	ldap "github.com/go-ldap/ldap/v3"
	"nativesso/internal/debugtrace"
	"nativesso/internal/domain"
	"nativesso/internal/safehttp"
)

type Inspection struct {
	UserCount    int
	GroupCount   int
	UserSamples  []string
	GroupSamples []string
}

func Validate(source domain.LDAPSource) error {
	if source.SyncIntervalMinutes != 0 && (source.SyncIntervalMinutes < 5 || source.SyncIntervalMinutes > 10080) {
		return fmt.Errorf("LDAP sync interval must be 0 or between 5 and 10080 minutes")
	}
	parsed, err := url.Parse(strings.TrimSpace(source.URL))
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "ldap" && parsed.Scheme != "ldaps") {
		return fmt.Errorf("URL must use ldap:// or ldaps:// and include a host")
	}
	if err := ValidateIdentity(source); err != nil {
		return err
	}
	if parsed.Scheme == "ldaps" && source.StartTLS {
		return fmt.Errorf("StartTLS cannot be combined with an ldaps:// URL")
	}
	ip := net.ParseIP(parsed.Hostname())
	loopback := strings.EqualFold(parsed.Hostname(), "localhost") || (ip != nil && ip.IsLoopback())
	if parsed.Scheme == "ldap" && !source.StartTLS && !loopback {
		return fmt.Errorf("external LDAP outside loopback requires LDAPS or StartTLS")
	}
	for label, value := range map[string]string{"base DN": source.BaseDN, "user base DN": source.UserBaseDN, "group base DN": source.GroupBaseDN, "user filter": source.UserFilter, "group filter": source.GroupFilter, "username attribute": source.UsernameAttr, "group name attribute": source.GroupNameAttr, "group member attribute": source.GroupMemberAttr} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", label)
		}
	}
	if len(source.ImportAttributes) > MaxImportAttributes {
		return fmt.Errorf("import at most %d attributes", MaxImportAttributes)
	}
	for _, name := range source.ImportAttributes {
		if !ValidAttributeName(name) {
			return fmt.Errorf("%q is not an LDAP attribute name", name)
		}
	}
	if err := validateProtection(source); err != nil {
		return err
	}
	if (source.BindDN == "") != (source.BindPassword == "") {
		return fmt.Errorf("bind DN and password must be configured together, or both left empty for anonymous search")
	}
	switch source.PasswordWrite {
	case "", domain.LDAPPasswordModify:
	case domain.LDAPPasswordAD:
		if parsed.Scheme != "ldaps" && !source.StartTLS {
			return fmt.Errorf("Active Directory password write-back requires LDAPS or StartTLS")
		}
	default:
		return fmt.Errorf("unknown password write-back mode %q", source.PasswordWrite)
	}
	if (source.WriteProfile || source.PasswordWrite != "" || source.WriteGroups || source.Provision.CreateUsers || source.Provision.CreateGroups) && source.BindDN == "" {
		return fmt.Errorf("write-back requires a bind DN with write access to the directory")
	}
	return ValidateProvisioning(source)
}

func Inspect(source domain.LDAPSource) (Inspection, error) {
	snapshot, err := Fetch(source)
	if err != nil {
		return Inspection{}, err
	}
	result := Inspection{UserCount: len(snapshot.Users), GroupCount: len(snapshot.Groups)}
	for _, user := range snapshot.Users {
		if len(result.UserSamples) == 5 {
			break
		}
		result.UserSamples = append(result.UserSamples, user.Username)
	}
	for _, group := range snapshot.Groups {
		if len(result.GroupSamples) == 5 {
			break
		}
		result.GroupSamples = append(result.GroupSamples, group.Name)
	}
	return result, nil
}

// Limits on what one synchronization accepts from a directory.
const (
	MaxSyncEntries          = 200000
	maxNameBytes            = 256
	maxImportedBytesPerUser = 64 << 10
)

func Fetch(source domain.LDAPSource) (domain.ExternalLDAPSnapshot, error) {
	if err := Validate(source); err != nil {
		return domain.ExternalLDAPSnapshot{}, err
	}
	connection, err := connect(source)
	if err != nil {
		return domain.ExternalLDAPSnapshot{}, err
	}
	defer connection.Close()
	// Credentials are never imported, whatever an older configuration lists.
	var importable []string
	for _, name := range source.ImportAttributes {
		if !IsSecretAttribute(name) {
			importable = append(importable, name)
		}
	}
	source.ImportAttributes = importable
	wanted := append([]string{source.UsernameAttr, source.EmailAttr, source.DisplayNameAttr}, source.ImportAttributes...)
	identityAttr := ""
	if source.IdentityMode == domain.LDAPIdentityUUID {
		identityAttr = IdentityAttribute(source)
		wanted = append(wanted, identityAttr)
	}
	users, err := search(connection, source.UserBaseDN, source.UserFilter, wanted)
	if err != nil {
		return domain.ExternalLDAPSnapshot{}, fmt.Errorf("user search failed: %w", err)
	}
	groups, err := search(connection, source.GroupBaseDN, source.GroupFilter, []string{source.GroupNameAttr, source.GroupMemberAttr, "member", "uniqueMember", "memberUid"})
	if err != nil {
		return domain.ExternalLDAPSnapshot{}, fmt.Errorf("group search failed: %w", err)
	}
	// A hostile or misconfigured directory must not be able to exhaust memory.
	if len(users.Entries) > MaxSyncEntries || len(groups.Entries) > MaxSyncEntries {
		return domain.ExternalLDAPSnapshot{}, fmt.Errorf("the directory returned more than %d entries: narrow the search filter or base DN", MaxSyncEntries)
	}
	result := domain.ExternalLDAPSnapshot{}
	for _, entry := range users.Entries {
		username := strings.TrimSpace(entry.GetAttributeValue(source.UsernameAttr))
		if username == "" || len(entry.DN) > maxNameBytes || len(username) > maxNameBytes {
			continue
		}
		display := strings.TrimSpace(entry.GetAttributeValue(source.DisplayNameAttr))
		if display == "" {
			display = username
		}
		if len(display) > maxNameBytes {
			display = display[:maxNameBytes]
		}
		user := domain.ExternalLDAPUser{DN: entry.DN, Username: username, Email: strings.TrimSpace(entry.GetAttributeValue(source.EmailAttr)), DisplayName: display}
		if identityAttr != "" {
			if ids := importedValues(entry, identityAttr); len(ids) > 0 {
				user.UniqueID = ids[0]
			}
		}
		imported := 0
		for _, name := range source.ImportAttributes {
			if values := importedValues(entry, name); len(values) > 0 {
				size := 0
				for _, v := range values {
					size += len(v)
				}
				if imported += size; imported > maxImportedBytesPerUser {
					break // an entry cannot make us store more than this, however many attributes it carries
				}
				if user.Attributes == nil {
					user.Attributes = map[string][]string{}
				}
				user.Attributes[name] = values
			}
		}
		result.Users = append(result.Users, user)
	}
	for _, entry := range groups.Entries {
		name := strings.TrimSpace(entry.GetAttributeValue(source.GroupNameAttr))
		if name == "" || len(entry.DN) > maxNameBytes || len(name) > maxNameBytes {
			continue
		}
		result.Groups = append(result.Groups, domain.ExternalLDAPGroup{DN: entry.DN, Name: name, Members: groupMembers(entry, source.GroupMemberAttr)})
	}
	if debugtrace.Active(debugtrace.CategorySource, source.ID) {
		skippedUsers, skippedGroups := len(users.Entries)-len(result.Users), len(groups.Entries)-len(result.Groups)
		detail := fmt.Sprintf("User search returned %d entries, %d imported%s\n", len(users.Entries), len(result.Users), skipNote(skippedUsers, "the username attribute %q was missing or a name was too long", source.UsernameAttr))
		detail += fmt.Sprintf("Group search returned %d entries, %d imported%s\n", len(groups.Entries), len(result.Groups), skipNote(skippedGroups, "the group name attribute %q was missing or a name was too long", source.GroupNameAttr))
		debugtrace.Source(source.ID, "LDAP fetch summary", fmt.Sprintf("%d users, %d groups", len(result.Users), len(result.Groups)), detail)
	}
	result.Diagnose = func(dns []string) map[string]string { return Diagnose(source, dns) }
	return result, nil
}

func Authenticate(source domain.LDAPSource, username, password string) error {
	if password == "" {
		return fmt.Errorf("empty LDAP passwords are not accepted")
	}
	if err := Validate(source); err != nil {
		return err
	}
	connection, err := connect(source)
	if err != nil {
		return err
	}
	defer connection.Close()
	// Sign-in only needs the entry to bind as. Being privileged in the directory does not block it: that check
	// guards write-back (writableUserDN) only.
	entry, err := lookupUser(connection, source, username)
	if err != nil {
		return err
	}
	dn := entry.DN
	if err = connection.Bind(dn, password); err != nil {
		return fmt.Errorf("LDAP user bind failed: %w", err)
	}
	return nil
}

// AuthenticateDN is Authenticate for an account already linked to a directory entry: it binds as that stored DN
// (after checking the entry still matches the user filter) instead of searching for whichever entry now carries the
// username, so a look-alike entry cannot sign in as the linked account.
func AuthenticateDN(source domain.LDAPSource, dn, password string) error {
	if password == "" {
		return fmt.Errorf("empty LDAP passwords are not accepted")
	}
	if strings.TrimSpace(dn) == "" {
		return fmt.Errorf("no linked LDAP entry")
	}
	if err := Validate(source); err != nil {
		return err
	}
	connection, err := connect(source)
	if err != nil {
		return err
	}
	defer connection.Close()
	request := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 2, 10, false, source.UserFilter, []string{"dn"}, nil)
	result, err := connection.Search(request)
	if err != nil || len(result.Entries) != 1 {
		return fmt.Errorf("the linked LDAP entry is no longer in scope")
	}
	if err = connection.Bind(result.Entries[0].DN, password); err != nil {
		return fmt.Errorf("LDAP user bind failed: %w", err)
	}
	return nil
}

// lookupUser finds the one entry for username under the source's user base and filter. It does not judge the
// entry: sign-in uses it as is, write-back goes through writableUserDN.
func lookupUser(connection *conn, source domain.LDAPSource, username string) (*ldap.Entry, error) {
	filter := fmt.Sprintf("(&%s(%s=%s))", source.UserFilter, source.UsernameAttr, ldap.EscapeFilter(username))
	request := ldap.NewSearchRequest(source.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, filter, []string{source.UsernameAttr, "adminCount", "memberOf"}, nil)
	result, err := connection.Search(request)
	if err != nil {
		return nil, fmt.Errorf("LDAP user lookup failed: %w", err)
	}
	if len(result.Entries) != 1 {
		return nil, fmt.Errorf("LDAP user lookup did not return exactly one entry")
	}
	return result.Entries[0], nil
}

// writableUserDN finds the entry for username and refuses it when it is protected. Write-back uses the source's
// service account, which can reset any password it has rights over, bypassing the directory's own password history
// and minimum age. It must not become a way to take over a directory administrator, so protected accounts are
// changed in the directory only. An entry is protected by the built-in Active Directory heuristic (adminCount,
// well-known administrative groups) or by the source's own protected DNs and groups.
func writableUserDN(connection *conn, source domain.LDAPSource, username string) (string, error) {
	entry, err := lookupUser(connection, source, username)
	if err != nil {
		return "", err
	}
	if privilegedEntry(entry) {
		return "", fmt.Errorf("this account is privileged in the directory (adminCount or a protected group): change it in the directory")
	}
	protected, err := configuredProtection(connection, source, entry, username)
	if err != nil {
		return "", err
	}
	if protected {
		return "", fmt.Errorf("this account is protected by the source's protected DNs or groups: change it in the directory")
	}
	return entry.DN, nil
}

// SetPassword writes a new password for username to the directory with the
// source's bind account, using the source's password write-back mode. The
// directory applies its own password policy and may refuse the value.
func SetPassword(source domain.LDAPSource, username, newPassword string) error {
	if source.PasswordWrite == "" {
		return fmt.Errorf("password write-back is disabled for this source")
	}
	if newPassword == "" {
		return fmt.Errorf("empty LDAP passwords are not accepted")
	}
	if err := Validate(source); err != nil {
		return err
	}
	connection, err := connect(source)
	if err != nil {
		return err
	}
	defer connection.Close()
	dn, err := writableUserDN(connection, source, username)
	if err != nil {
		return err
	}
	switch source.PasswordWrite {
	case domain.LDAPPasswordModify:
		if _, err = connection.PasswordModify(ldap.NewPasswordModifyRequest(dn, "", newPassword)); err != nil {
			return fmt.Errorf("LDAP password modify failed: %w", err)
		}
	case domain.LDAPPasswordAD:
		request := ldap.NewModifyRequest(dn, nil)
		request.Replace("unicodePwd", []string{adPassword(newPassword)})
		if err = connection.Modify(request); err != nil {
			return fmt.Errorf("Active Directory password change failed: %w", err)
		}
	}
	return nil
}

// adPassword encodes a password the way Active Directory expects unicodePwd:
// the value in double quotes, as UTF-16 little-endian.
func adPassword(value string) string {
	units := utf16.Encode([]rune(`"` + value + `"`))
	encoded := make([]byte, 2*len(units))
	for i, unit := range units {
		encoded[2*i], encoded[2*i+1] = byte(unit), byte(unit>>8)
	}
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
	if !source.WriteProfile {
		return fmt.Errorf("profile write-back is disabled for this source")
	}
	if err := Validate(source); err != nil {
		return err
	}
	request := ldap.NewModifyRequest("", nil)
	if change.Email != nil {
		attribute := strings.TrimSpace(source.EmailAttr)
		if attribute == "" {
			return fmt.Errorf("this source has no email attribute to write")
		}
		if *change.Email == "" {
			request.Replace(attribute, []string{})
		} else {
			request.Replace(attribute, []string{*change.Email})
		}
	}
	if change.DisplayName != nil {
		attribute := strings.TrimSpace(source.DisplayNameAttr)
		if attribute == "" {
			return fmt.Errorf("this source has no display-name attribute to write")
		}
		if *change.DisplayName == "" {
			return fmt.Errorf("display name is required")
		}
		request.Replace(attribute, []string{*change.DisplayName})
	}
	if len(request.Changes) == 0 {
		return nil
	}
	connection, err := connect(source)
	if err != nil {
		return err
	}
	defer connection.Close()
	if request.DN, err = writableUserDN(connection, source, username); err != nil {
		return err
	}
	if err = connection.Modify(request); err != nil {
		return fmt.Errorf("LDAP modify failed: %w", err)
	}
	return nil
}

func connect(source domain.LDAPSource) (*conn, error) {
	parsed, _ := url.Parse(source.URL)
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if strings.TrimSpace(source.CAPEM) != "" && !roots.AppendCertsFromPEM([]byte(source.CAPEM)) {
		return nil, fmt.Errorf("custom CA bundle does not contain a valid PEM certificate")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), RootCAs: roots}
	started := time.Now()
	raw, err := ldap.DialURL(source.URL, ldap.DialWithDialer(safehttp.ConnectorDialer(10*time.Second)), ldap.DialWithTLSConfig(tlsConfig))
	if debugtrace.Active(debugtrace.CategorySource, source.ID) {
		mode := "plain LDAP"
		switch {
		case parsed != nil && parsed.Scheme == "ldaps":
			mode = "LDAPS (TLS from the first byte)"
		case source.StartTLS:
			mode = "LDAP, then StartTLS"
		}
		trusted := "system roots"
		if strings.TrimSpace(source.CAPEM) != "" {
			trusted += " and the source's own CA chain"
		}
		detail := fmt.Sprintf("Connect to %s\n  mode: %s\n  TLS server name: %s\n  trusted CAs: %s\n  dial timeout: 10s, operation timeout: 20s\n", source.URL, mode, tlsConfig.ServerName, trusted)
		outcome := "connected"
		if err != nil {
			outcome = "error: " + describeError(err)
			detail += fmt.Sprintf("Error after %s\n  %s\n%s", time.Since(started).Round(time.Millisecond), describeError(err), describeTLSError(err))
		} else {
			detail += fmt.Sprintf("Connected after %s\n%s", time.Since(started).Round(time.Millisecond), (&conn{Conn: raw}).tlsSummary())
		}
		debugtrace.Source(source.ID, "LDAP connect", outcome, detail)
	}
	if err != nil {
		return nil, fmt.Errorf("connect or verify LDAP TLS certificate: %w", err)
	}
	connection := &conn{Conn: raw, id: source.ID}
	connection.SetTimeout(20 * time.Second)
	if source.StartTLS {
		if err = connection.StartTLS(tlsConfig); err != nil {
			connection.Close()
			return nil, fmt.Errorf("StartTLS or certificate verification failed: %w", err)
		}
	}
	if source.BindDN != "" {
		if err = connection.Bind(source.BindDN, source.BindPassword); err != nil {
			connection.Close()
			return nil, fmt.Errorf("LDAP bind failed: %w", err)
		}
	}
	return connection, nil
}

func search(connection *conn, baseDN, filter string, attributes []string) (*ldap.SearchResult, error) {
	clean := make([]string, 0, len(attributes))
	seen := map[string]bool{}
	for _, attribute := range attributes {
		attribute = strings.TrimSpace(attribute)
		if attribute != "" && !seen[attribute] {
			seen[attribute] = true
			clean = append(clean, attribute)
		}
	}
	request := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 20, false, filter, clean, nil)
	// Page by hand so a hostile directory is cut off at the cap instead of being loaded in full first.
	paging := ldap.NewControlPaging(500)
	request.Controls = append(request.Controls, paging)
	result := &ldap.SearchResult{}
	for {
		page, err := connection.Search(request)
		if err != nil {
			return nil, err
		}
		result.Entries = append(result.Entries, page.Entries...)
		if len(result.Entries) > MaxSyncEntries {
			return nil, fmt.Errorf("the directory returned more than %d entries: narrow the search filter or base DN", MaxSyncEntries)
		}
		control, _ := ldap.FindControl(page.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if control == nil || len(control.Cookie) == 0 {
			return result, nil
		}
		paging.SetCookie(control.Cookie)
	}
}

func init() {
	// The library default accepts a 2 GiB packet from the directory.
	ber.MaxPacketLengthBytes = 32 << 20
}

// groupMembers merges every membership attribute of a group entry: the
// configured one plus member (groupOfNames), uniqueMember and memberUid
// (posixGroup), so one source can mix group types. Values that match no user
// or group are ignored when the directory is synchronized.
func groupMembers(entry *ldap.Entry, configured string) []string {
	var members []string
	seen := map[string]bool{}
	for _, attribute := range []string{configured, "member", "uniqueMember", "memberUid"} {
		if strings.TrimSpace(attribute) == "" {
			continue
		}
		for _, value := range attrValues(entry, attribute) {
			if key := strings.ToLower(value); !seen[key] {
				seen[key] = true
				members = append(members, value)
			}
		}
	}
	return members
}

const unexplainedMissing = "not returned by the directory search: deleted, moved outside the user base DN, no longer matching the user filter, or not readable by the bind account"

// Diagnose explains why entries a source used to return were not in the latest search, by asking the directory
// about each DN directly. It asks about at most 100 entries; the rest get the general explanation.
func Diagnose(source domain.LDAPSource, dns []string) map[string]string {
	out := make(map[string]string, len(dns))
	connection, err := connect(source)
	if err != nil {
		for _, dn := range dns {
			out[dn] = unexplainedMissing
		}
		return out
	}
	defer connection.Close()
	for i, dn := range dns {
		if i >= 100 {
			out[dn] = unexplainedMissing
			continue
		}
		out[dn] = diagnoseEntry(connection, source, dn)
	}
	return out
}

func diagnoseEntry(connection *conn, source domain.LDAPSource, dn string) string {
	read := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", []string{source.UsernameAttr}, nil)
	result, err := connection.Search(read)
	switch {
	case err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		return "the entry no longer exists in the directory: it was deleted or moved"
	case err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights):
		return "the bind account is not allowed to read the entry"
	case err != nil:
		return unexplainedMissing
	case len(result.Entries) == 0:
		return "the entry no longer exists in the directory (deleted or moved), or the bind account cannot read it"
	}
	entry := result.Entries[0]
	if base := strings.ToLower(strings.TrimSpace(source.UserBaseDN)); base != "" && !strings.HasSuffix(strings.ToLower(dn), base) {
		return "the entry is outside the user base DN (" + source.UserBaseDN + ")"
	}
	if strings.TrimSpace(entry.GetAttributeValue(source.UsernameAttr)) == "" {
		return "the entry has no " + source.UsernameAttr + " attribute"
	}
	match := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, source.UserFilter, []string{"dn"}, nil)
	if found, ferr := connection.Search(match); ferr == nil && len(found.Entries) == 0 {
		return "the entry still exists but no longer matches the user filter " + source.UserFilter
	}
	return "the entry exists and matches, but the search did not return it: check the bind account's read access and the directory's search limits"
}

// protectedGroupNames are directory groups whose members are treated as privileged (compared with the
// group's common name, case-insensitively).
var protectedGroupNames = map[string]bool{
	"domain admins": true, "enterprise admins": true, "schema admins": true, "administrators": true,
	"account operators": true, "backup operators": true, "server operators": true, "print operators": true,
	"key admins": true, "enterprise key admins": true, "dnsadmins": true, "group policy creator owners": true,
}

// privilegedEntry reports whether a directory entry is a protected account: Active Directory marks those with
// adminCount=1, and membership of the well-known administrative groups is checked by name as well.
func privilegedEntry(entry *ldap.Entry) bool {
	// Attribute names are matched ignoring case: a directory may echo them in its own spelling, and a miss here
	// would leave a privileged account unprotected.
	if values := entry.GetEqualFoldAttributeValues("adminCount"); len(values) > 0 && strings.TrimSpace(values[0]) == "1" {
		return true
	}
	for _, dn := range entry.GetEqualFoldAttributeValues("memberOf") {
		first, _, _ := strings.Cut(dn, ",")
		if name, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(first)), "cn="); ok && protectedGroupNames[name] {
			return true
		}
	}
	return false
}

// skipNote explains entries that were left out of a synchronization.
func skipNote(skipped int, reason string, attribute string) string {
	if skipped <= 0 {
		return ""
	}
	return fmt.Sprintf(" (%d skipped: %s)", skipped, fmt.Sprintf(reason, attribute))
}

// IdentityAttribute is the unique ID attribute of a source that identifies users by it: the configured one, or by
// default objectGUID on Active Directory (recognised by sAMAccountName as the username attribute) and entryUUID
// elsewhere.
func IdentityAttribute(source domain.LDAPSource) string {
	if attr := strings.TrimSpace(source.IdentityAttr); attr != "" {
		return attr
	}
	if strings.EqualFold(strings.TrimSpace(source.UsernameAttr), "sAMAccountName") {
		return "objectGUID"
	}
	return "entryUUID"
}

// ValidateIdentity checks how a source identifies its users.
func ValidateIdentity(source domain.LDAPSource) error {
	switch source.IdentityMode {
	case "", domain.LDAPIdentityDN, domain.LDAPIdentityLogin:
		return nil
	case domain.LDAPIdentityUUID:
		attr := IdentityAttribute(source)
		if !ValidAttributeName(attr) || strings.EqualFold(attr, "dn") {
			return fmt.Errorf("%q cannot be used as the unique ID attribute", attr)
		}
		if IsSecretAttribute(attr) {
			return fmt.Errorf("%q holds credentials and cannot be used as the unique ID attribute", attr)
		}
		return nil
	}
	return fmt.Errorf("unknown way to identify users %q: use dn, uuid or login", source.IdentityMode)
}
