package ldapsource

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	ldap "github.com/go-ldap/ldap/v3"
	"nativesso/internal/domain"
)

// attrName matches an LDAP attribute description or object class name. It is
// deliberately strict: these names come from the administration form and end
// up in directory write requests.
var attrName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*(;[A-Za-z0-9-]+)*$`)

// Preset is a ready-made configuration for a common kind of directory: the
// search filters, attribute names and creation options that go together.
type Preset struct {
	ID, Label                                                           string
	UserFilter, GroupFilter                                             string
	UsernameAttr, EmailAttr, DisplayNameAttr, GroupNameAttr, MemberAttr string
	Provision                                                           domain.LDAPProvisioning
}

// Presets lists the built-in presets.
func Presets() []Preset {
	return []Preset{
		{ID: "openldap", Label: "OpenLDAP / 389 Directory Server: inetOrgPerson and groupOfNames",
			UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)",
			UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", MemberAttr: "member",
			Provision: domain.LDAPProvisioning{UserClasses: "inetOrgPerson", UserRDNAttr: "uid", GroupKind: domain.LDAPGroupOfNames}},
		{ID: "posix", Label: "POSIX accounts: inetOrgPerson + posixAccount and posixGroup",
			UserFilter: "(objectClass=posixAccount)", GroupFilter: "(objectClass=posixGroup)",
			UsernameAttr: "uid", EmailAttr: "mail", DisplayNameAttr: "cn", GroupNameAttr: "cn", MemberAttr: "memberUid",
			Provision: domain.LDAPProvisioning{UserClasses: "inetOrgPerson,posixAccount,shadowAccount", UserRDNAttr: "uid", GroupKind: domain.LDAPPosixGroup, HomeTemplate: "/home/{username}", LoginShell: "/bin/bash", FirstID: 10000}},
		{ID: "ad", Label: "Active Directory: user and group (needs LDAPS or StartTLS)",
			UserFilter: "(&(objectCategory=person)(objectClass=user))", GroupFilter: "(objectClass=group)",
			UsernameAttr: "sAMAccountName", EmailAttr: "mail", DisplayNameAttr: "displayName", GroupNameAttr: "cn", MemberAttr: "member",
			Provision: domain.LDAPProvisioning{UserClasses: "top,person,organizationalPerson,user", UserRDNAttr: "cn", GroupKind: domain.LDAPADGroup}},
	}
}

// ApplyPreset overwrites a source's filters, attribute names and creation
// options with those of the named preset. The creation switches and the
// connection settings are kept.
func ApplyPreset(source *domain.LDAPSource, id string) error {
	for _, preset := range Presets() {
		if preset.ID != id {
			continue
		}
		source.UserFilter, source.GroupFilter = preset.UserFilter, preset.GroupFilter
		source.UsernameAttr, source.EmailAttr, source.DisplayNameAttr = preset.UsernameAttr, preset.EmailAttr, preset.DisplayNameAttr
		source.GroupNameAttr, source.GroupMemberAttr = preset.GroupNameAttr, preset.MemberAttr
		keepUsers, keepGroups := source.Provision.CreateUsers, source.Provision.CreateGroups
		source.Provision = preset.Provision
		source.Provision.CreateUsers, source.Provision.CreateGroups = keepUsers, keepGroups
		return nil
	}
	return fmt.Errorf("unknown preset %q", id)
}

func splitList(value string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		if !seen[strings.ToLower(part)] {
			seen[strings.ToLower(part)] = true
			out = append(out, part)
		}
	}
	return out
}

// ValidateProvisioning checks the creation options of a source.
func ValidateProvisioning(source domain.LDAPSource) error {
	p := source.Provision
	for _, class := range append(splitList(p.UserClasses), splitList(p.GroupExtraClasses)...) {
		if !attrName.MatchString(class) {
			return fmt.Errorf("object class %q is not valid", class)
		}
	}
	if p.UserRDNAttr != "" && !attrName.MatchString(p.UserRDNAttr) {
		return fmt.Errorf("user RDN attribute %q is not valid", p.UserRDNAttr)
	}
	switch p.GroupKind {
	case "", domain.LDAPGroupOfNames, domain.LDAPGroupOfUniqueNames, domain.LDAPPosixGroup, domain.LDAPADGroup:
	default:
		return fmt.Errorf("unknown group type %q", p.GroupKind)
	}
	for label, lines := range map[string]string{"user attributes": p.UserExtraAttrs, "group attributes": p.GroupExtraAttrs} {
		if _, err := parseExtra(lines); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
	}
	if p.DefaultGID < 0 || p.FirstID < 0 {
		return fmt.Errorf("numeric IDs cannot be negative")
	}
	if p.CreateUsers && len(splitList(p.UserClasses)) == 0 {
		return fmt.Errorf("creating users needs at least one object class")
	}
	if (p.CreateUsers || p.CreateGroups || source.WriteGroups) && source.BindDN == "" {
		return fmt.Errorf("writing to the directory requires a bind DN with write access")
	}
	return nil
}

type extraAttr struct{ name, value string }

// parseExtra reads "attribute=value" lines; blank lines and # comments are skipped.
func parseExtra(text string) ([]extraAttr, error) {
	var out []extraAttr
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || !attrName.MatchString(name) {
			return nil, fmt.Errorf("%q is not in the form attribute=value", line)
		}
		out = append(out, extraAttr{name, strings.TrimSpace(value)})
	}
	return out, nil
}

// entryBuilder collects attributes case-insensitively, keeping first-seen order.
type entryBuilder struct {
	order  []string
	values map[string][]string
}

func newBuilder() *entryBuilder { return &entryBuilder{values: map[string][]string{}} }

func (b *entryBuilder) key(name string) string { return strings.ToLower(name) }

// set replaces an attribute.
func (b *entryBuilder) set(name string, values ...string) {
	k := b.key(name)
	if _, ok := b.values[k]; !ok {
		b.order = append(b.order, name)
	}
	b.values[k] = values
}

// add appends a value, creating the attribute when needed.
func (b *entryBuilder) add(name string, values ...string) {
	k := b.key(name)
	if _, ok := b.values[k]; !ok {
		b.order = append(b.order, name)
	}
	b.values[k] = append(b.values[k], values...)
}

func (b *entryBuilder) has(name string) bool { return len(b.values[b.key(name)]) > 0 }

func (b *entryBuilder) request(dn string) *ldap.AddRequest {
	request := ldap.NewAddRequest(dn, nil)
	for _, name := range b.order {
		if values := b.values[b.key(name)]; len(values) > 0 {
			request.Attribute(name, values)
		}
	}
	return request
}

// forbiddenRequestAttributes can never be set from a create request, whatever the
// source configuration says: they decide identity, privilege and credentials in
// the directory, and the account that may create users is not the one trusted
// with them. (uidNumber and gidNumber are allocated by NativeSSO itself.)
var forbiddenRequestAttributes = map[string]bool{
	"uidnumber": true, "gidnumber": true, "objectsid": true, "sidhistory": true, "primarygroupid": true,
	"useraccountcontrol": true, "admincount": true, "serviceprincipalname": true, "msds-allowedtodelegateto": true,
	"msds-allowedtoactonbehalfofotheridentity": true, "ntsecuritydescriptor": true, "pwdlastset": true,
	"member": true, "memberof": true, "uniquemember": true, "memberuid": true,
	"userpassword": true, "unicodepwd": true, "sambantpassword": true, "sambalmpassword": true,
	"objectclass": true, "dn": true, "distinguishedname": true,
	// identity attributes: duplicates shadow or lock out real accounts, and some feed cloud account soft-matching
	"uid": true, "samaccountname": true, "userprincipalname": true, "mail": true, "proxyaddresses": true, "cn": true,
	// privilege attributes of directories other than Active Directory
	"nsroledn": true, "ds-privilege-name": true, "pwdpolicysubentry": true, "authorizedservice": true, "host": true,
	"altsecurityidentities": true,
}

// checkRequestExtra rejects a per-request attribute list that touches a forbidden attribute.
func checkRequestExtra(text string) error {
	extras, err := parseExtra(text)
	if err != nil {
		return err
	}
	for _, extra := range extras {
		name := strings.ToLower(strings.TrimSpace(extra.name))
		if i := strings.Index(name, ";"); i >= 0 {
			name = name[:i]
		}
		if forbiddenRequestAttributes[name] {
			return fmt.Errorf("attribute %q cannot be set when creating an entry", extra.name)
		}
	}
	return nil
}

// applyExtra merges administrator-supplied attributes. The first line for an
// attribute replaces a default; further lines for it add values.
func (b *entryBuilder) applyExtra(text string, vars map[string]string) error {
	extras, err := parseExtra(text)
	if err != nil {
		return err
	}
	replaced := map[string]bool{}
	for _, extra := range extras {
		value := extra.value
		for name, replacement := range vars {
			value = strings.ReplaceAll(value, "{"+name+"}", replacement)
		}
		k := b.key(extra.name)
		if k == "objectclass" || replaced[k] {
			b.add(extra.name, value)
			continue
		}
		replaced[k] = true
		b.set(extra.name, value)
	}
	return nil
}

func hasClass(classes []string, wanted ...string) bool {
	for _, class := range classes {
		for _, w := range wanted {
			if strings.EqualFold(class, w) {
				return true
			}
		}
	}
	return false
}

func lastWord(text string) string {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}
func firstWord(text string) string {
	fields := strings.Fields(text)
	if len(fields) < 2 {
		return ""
	}
	return fields[0]
}

// nextID returns the next free numeric ID for attr under base: one above the
// largest in use, and at least first. Two simultaneous creations can race for
// the same number; directories with a uniqueness plugin then reject the second.
func nextID(connection *conn, base, attr string, first int) (int, error) {
	if first <= 0 {
		first = 10000
	}
	result, err := search(connection, base, "("+attr+"=*)", []string{attr})
	if err != nil {
		return 0, fmt.Errorf("allocating %s failed: %w", attr, err)
	}
	next := first
	for _, entry := range result.Entries {
		if value, convErr := strconv.Atoi(attrValue(entry, attr)); convErr == nil && value >= next {
			next = value + 1
		}
	}
	return next, nil
}

// checkRequestedID refuses a uidNumber or gidNumber taken from a request unless it is in the range NativeSSO
// allocates from (at least FirstID, so never root, wheel, sudo or an existing system account) and, when unique is
// set, not already used under base.
func checkRequestedID(connection *conn, base, attr string, value, first int, unique bool) error {
	if first <= 0 {
		first = 10000
	}
	if value < first {
		return fmt.Errorf("%s %d is below %d, the first number NativeSSO hands out; leave it empty to have one allocated", attr, value, first)
	}
	if !unique {
		return nil
	}
	if used, err := exists(connection, base, "("+attr+"="+strconv.Itoa(value)+")"); err != nil {
		return err
	} else if used {
		return fmt.Errorf("%s %d is already in use", attr, value)
	}
	return nil
}

// allowedShells are the login shells a request may choose besides the one the source is configured with.
var allowedShells = map[string]bool{"/bin/bash": true, "/bin/sh": true, "/bin/zsh": true, "/usr/bin/bash": true, "/usr/bin/zsh": true, "/usr/sbin/nologin": true, "/sbin/nologin": true, "/bin/false": true}

// checkRequestedHomeShell keeps a requested home directory under the root of the source's template and a requested
// shell to a short list.
func checkRequestedHomeShell(p domain.LDAPProvisioning, home, shell string, homeRequested, shellRequested bool) error {
	if homeRequested {
		template := valueOr(p.HomeTemplate, "/home/{username}")
		root, _, _ := strings.Cut(template, "{username}")
		root = strings.TrimRight(root, "/") + "/"
		if root == "/" || !strings.HasPrefix(home, root) || strings.Contains(home, "..") || strings.ContainsAny(home, "\x00\n") {
			return fmt.Errorf("home directory must be under %s", root)
		}
	}
	if shellRequested && !allowedShells[shell] && shell != valueOr(p.LoginShell, "/bin/bash") {
		return fmt.Errorf("login shell %q is not allowed", shell)
	}
	return nil
}

func exists(connection *conn, base, filter string) (bool, error) {
	request := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 10, false, filter, []string{"1.1"}, nil)
	result, err := connection.Search(request)
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return false, err
	}
	return result != nil && len(result.Entries) > 0, nil
}

// CreateUser adds a user to the directory using the source's creation options
// and returns the new entry's DN. A password, when given, is set with the
// source's password mode; if that fails the entry is removed again.
func CreateUser(source domain.LDAPSource, in domain.LDAPNewUser) (string, error) {
	p := source.Provision
	if !p.CreateUsers {
		return "", fmt.Errorf("creating users in this directory is disabled for the source")
	}
	if err := Validate(source); err != nil {
		return "", err
	}
	if err := ValidateProvisioning(source); err != nil {
		return "", err
	}
	username, display := strings.TrimSpace(in.Username), strings.TrimSpace(in.DisplayName)
	if username == "" || strings.ContainsAny(username, " \t\r\n,=+<>#;\"\\") {
		return "", fmt.Errorf("username is required and cannot contain spaces or DN special characters")
	}
	if display == "" {
		display = username
	}
	if in.Password != "" && len(in.Password) < 12 {
		return "", fmt.Errorf("password must be at least 12 characters")
	}
	classes := splitList(p.UserClasses)
	connection, err := connect(source)
	if err != nil {
		return "", err
	}
	defer connection.Close()
	taken, err := exists(connection, source.UserBaseDN, fmt.Sprintf("(%s=%s)", source.UsernameAttr, ldap.EscapeFilter(username)))
	if err != nil {
		return "", fmt.Errorf("LDAP user lookup failed: %w", err)
	}
	if taken {
		return "", fmt.Errorf("user %q already exists in the directory", username)
	}

	rdnAttr := strings.TrimSpace(p.UserRDNAttr)
	if rdnAttr == "" {
		rdnAttr = source.UsernameAttr
	}
	rdnValue := username
	if !strings.EqualFold(rdnAttr, source.UsernameAttr) {
		rdnValue = display
	}
	dn := rdnAttr + "=" + ldap.EscapeDN(rdnValue) + "," + source.UserBaseDN
	if err = checkCreateAllowed(source, dn); err != nil {
		return "", err
	}

	person := hasClass(classes, "person", "organizationalPerson", "inetOrgPerson", "user")
	posix := hasClass(classes, "posixAccount")
	activeDirectory := hasClass(classes, "user") && !hasClass(classes, "inetOrgPerson")
	b := newBuilder()
	b.set("objectClass", classes...)
	b.set(source.UsernameAttr, username)
	b.set(rdnAttr, rdnValue)
	if person || strings.EqualFold(source.DisplayNameAttr, "cn") {
		b.set("cn", display)
	}
	if source.DisplayNameAttr != "" {
		b.set(source.DisplayNameAttr, display)
	}
	if in.Email != "" && source.EmailAttr != "" {
		b.set(source.EmailAttr, strings.TrimSpace(in.Email))
	}
	if person {
		surname := strings.TrimSpace(in.Surname)
		if surname == "" {
			surname = lastWord(display)
		}
		if surname == "" {
			surname = username
		}
		b.set("sn", surname)
		given := strings.TrimSpace(in.GivenName)
		if given == "" {
			given = firstWord(display)
		}
		if given != "" && (hasClass(classes, "inetOrgPerson") || activeDirectory) {
			b.set("givenName", given)
		}
	}
	uid, gid, home, shell := in.UIDNumber, in.GIDNumber, strings.TrimSpace(in.HomeDirectory), strings.TrimSpace(in.LoginShell)
	if posix {
		if uid == 0 {
			if uid, err = nextID(connection, source.UserBaseDN, "uidNumber", p.FirstID); err != nil {
				return "", err
			}
		} else if err = checkRequestedID(connection, source.UserBaseDN, "uidNumber", uid, p.FirstID, true); err != nil {
			return "", err
		}
		if in.GIDNumber != 0 {
			if err = checkRequestedID(connection, source.GroupBaseDN, "gidNumber", gid, p.FirstID, false); err != nil {
				return "", err
			}
		}
		if gid == 0 {
			gid = p.DefaultGID
		}
		if gid == 0 {
			gid = uid
		}
		if home == "" {
			home = valueOr(p.HomeTemplate, "/home/{username}")
		}
		if shell == "" {
			shell = valueOr(p.LoginShell, "/bin/bash")
		}
		home = strings.ReplaceAll(home, "{username}", username)
		if in.HomeDirectory != "" || in.LoginShell != "" {
			if err = checkRequestedHomeShell(p, home, shell, in.HomeDirectory != "", in.LoginShell != ""); err != nil {
				return "", err
			}
		}
		b.set("uidNumber", strconv.Itoa(uid))
		b.set("gidNumber", strconv.Itoa(gid))
		b.set("homeDirectory", home)
		b.set("loginShell", shell)
	}
	if activeDirectory {
		if !strings.EqualFold(source.UsernameAttr, "sAMAccountName") {
			b.set("sAMAccountName", username)
		}
		b.set("userAccountControl", "514") // normal account, disabled until a password is set
	}
	vars := map[string]string{"username": username, "displayname": display, "email": strings.TrimSpace(in.Email), "uidnumber": strconv.Itoa(uid), "gidnumber": strconv.Itoa(gid), "home": home}
	if err = b.applyExtra(p.UserExtraAttrs, vars); err != nil {
		return "", err
	}
	if err = checkRequestExtra(in.ExtraAttrs); err != nil {
		return "", err
	}
	if err = b.applyExtra(in.ExtraAttrs, vars); err != nil {
		return "", err
	}
	if err = connection.Add(b.request(dn)); err != nil {
		return "", fmt.Errorf("LDAP add failed: %w", err)
	}

	if in.Password != "" {
		if err = setPasswordOn(connection, source, dn, in.Password); err != nil {
			_ = connection.Del(ldap.NewDelRequest(dn, nil))
			return "", err
		}
		if activeDirectory {
			enable := ldap.NewModifyRequest(dn, nil)
			enable.Replace("userAccountControl", []string{"512"})
			if err = connection.Modify(enable); err != nil {
				return dn, fmt.Errorf("user created but could not be enabled: %w", err)
			}
		}
	}
	return dn, nil
}

// setPasswordOn writes a password with the source's mode; without one, the
// Password Modify operation, which nearly every directory except AD supports.
func setPasswordOn(connection *conn, source domain.LDAPSource, dn, newPassword string) error {
	if source.PasswordWrite == domain.LDAPPasswordAD || hasClass(splitList(source.Provision.UserClasses), "user") && !hasClass(splitList(source.Provision.UserClasses), "inetOrgPerson") {
		request := ldap.NewModifyRequest(dn, nil)
		request.Replace("unicodePwd", []string{adPassword(newPassword)})
		if err := connection.Modify(request); err != nil {
			return fmt.Errorf("Active Directory password could not be set: %w", err)
		}
		return nil
	}
	if _, err := connection.PasswordModify(ldap.NewPasswordModifyRequest(dn, "", newPassword)); err != nil {
		return fmt.Errorf("LDAP password could not be set: %w", err)
	}
	return nil
}

// CreateGroup adds a group to the directory and returns its DN and, for a
// posixGroup, its gidNumber.
func CreateGroup(source domain.LDAPSource, in domain.LDAPNewGroup) (string, int, error) {
	p := source.Provision
	if !p.CreateGroups {
		return "", 0, fmt.Errorf("creating groups in this directory is disabled for the source")
	}
	if err := Validate(source); err != nil {
		return "", 0, err
	}
	if err := ValidateProvisioning(source); err != nil {
		return "", 0, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || strings.ContainsAny(name, ",=+<>#;\"\\\r\n") {
		return "", 0, fmt.Errorf("group name is required and cannot contain DN special characters")
	}
	kind := valueOr(in.Kind, valueOr(p.GroupKind, domain.LDAPGroupOfNames))
	connection, err := connect(source)
	if err != nil {
		return "", 0, err
	}
	defer connection.Close()
	taken, err := exists(connection, source.GroupBaseDN, fmt.Sprintf("(%s=%s)", source.GroupNameAttr, ldap.EscapeFilter(name)))
	if err != nil {
		return "", 0, fmt.Errorf("LDAP group lookup failed: %w", err)
	}
	if taken {
		return "", 0, fmt.Errorf("group %q already exists in the directory", name)
	}
	dn := source.GroupNameAttr + "=" + ldap.EscapeDN(name) + "," + source.GroupBaseDN
	if err = checkCreateAllowed(source, dn); err != nil {
		return "", 0, err
	}
	if reason := protectedGroupReason(source, dn); reason != "" {
		return "", 0, fmt.Errorf("cannot create group %s: it %s", dn, reason)
	}

	b := newBuilder()
	var classes []string
	gid := 0
	switch kind {
	case domain.LDAPGroupOfNames:
		classes = []string{"top", "groupOfNames"}
		b.set("member", dn) // the schema requires one member; the group itself is the placeholder
	case domain.LDAPGroupOfUniqueNames:
		classes = []string{"top", "groupOfUniqueNames"}
		b.set("uniqueMember", dn)
	case domain.LDAPPosixGroup:
		classes = []string{"top", "posixGroup"}
		if gid = in.GIDNumber; gid == 0 {
			if gid, err = nextID(connection, source.GroupBaseDN, "gidNumber", p.FirstID); err != nil {
				return "", 0, err
			}
		} else if err = checkRequestedID(connection, source.GroupBaseDN, "gidNumber", gid, p.FirstID, true); err != nil {
			return "", 0, err
		}
		b.set("gidNumber", strconv.Itoa(gid))
	case domain.LDAPADGroup:
		classes = []string{"top", "group"}
		b.set("sAMAccountName", name)
		b.set("groupType", "-2147483646") // global security group
	default:
		return "", 0, fmt.Errorf("unknown group type %q", kind)
	}
	for _, class := range splitList(p.GroupExtraClasses) {
		if !hasClass(classes, class) {
			classes = append(classes, class)
		}
	}
	b.set("objectClass", classes...)
	b.set(source.GroupNameAttr, name)
	if description := strings.TrimSpace(in.Description); description != "" {
		b.set("description", description)
	}
	vars := map[string]string{"name": name, "gidnumber": strconv.Itoa(gid)}
	if err = b.applyExtra(p.GroupExtraAttrs, vars); err != nil {
		return "", 0, err
	}
	if err = checkRequestExtra(in.ExtraAttrs); err != nil {
		return "", 0, err
	}
	if err = b.applyExtra(in.ExtraAttrs, vars); err != nil {
		return "", 0, err
	}
	if err = connection.Add(b.request(dn)); err != nil {
		return "", 0, fmt.Errorf("LDAP add failed: %w", err)
	}
	return dn, gid, nil
}

// Detection is what Detect learned from the existing entries.
type Detection struct {
	Provision domain.LDAPProvisioning
	Notes     []string
}

// Detect looks at the entries already in the directory and derives the
// creation options that match them: object classes, group type, and for POSIX
// accounts the home directory pattern, shell and primary group. The creation
// switches in the result are left as in source.
func Detect(source domain.LDAPSource) (Detection, error) {
	if err := Validate(source); err != nil {
		return Detection{}, err
	}
	connection, err := connect(source)
	if err != nil {
		return Detection{}, err
	}
	defer connection.Close()
	out := Detection{Provision: source.Provision}
	sample := func(base, filter string, attrs []string) (*ldap.Entry, error) {
		request := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 20, false, filter, attrs, nil)
		result, searchErr := connection.Search(request)
		if searchErr != nil && !ldap.IsErrorWithCode(searchErr, ldap.LDAPResultSizeLimitExceeded) {
			return nil, searchErr
		}
		if result == nil || len(result.Entries) == 0 {
			return nil, nil
		}
		return result.Entries[0], nil
	}
	user, err := sample(source.UserBaseDN, source.UserFilter, []string{"objectClass", source.UsernameAttr, "homeDirectory", "loginShell", "gidNumber", "sAMAccountName"})
	if err != nil {
		return out, fmt.Errorf("user search failed: %w", err)
	}
	if user == nil {
		out.Notes = append(out.Notes, "no users found to learn from; user settings unchanged")
	} else {
		var classes []string
		for _, class := range attrValues(user, "objectClass") {
			if !strings.EqualFold(class, "top") {
				classes = append(classes, class)
			}
		}
		if len(classes) > 0 {
			out.Provision.UserClasses = strings.Join(classes, ",")
		}
		if first, _, ok := strings.Cut(user.DN, "="); ok {
			out.Provision.UserRDNAttr = strings.TrimSpace(first)
		}
		if home := attrValue(user, "homeDirectory"); home != "" {
			username := attrValue(user, source.UsernameAttr)
			if username != "" && strings.HasSuffix(home, "/"+username) {
				home = strings.TrimSuffix(home, username) + "{username}"
			}
			out.Provision.HomeTemplate = home
		}
		if shell := attrValue(user, "loginShell"); shell != "" {
			out.Provision.LoginShell = shell
		}
		if gid, convErr := strconv.Atoi(attrValue(user, "gidNumber")); convErr == nil && gid > 0 {
			out.Provision.DefaultGID = gid
		}
		out.Notes = append(out.Notes, "users: "+out.Provision.UserClasses+", named by "+valueOr(out.Provision.UserRDNAttr, source.UsernameAttr))
	}
	group, err := sample(source.GroupBaseDN, source.GroupFilter, []string{"objectClass"})
	if err != nil {
		return out, fmt.Errorf("group search failed: %w", err)
	}
	if group == nil {
		out.Notes = append(out.Notes, "no groups found to learn from; group settings unchanged")
	} else {
		classes := attrValues(group, "objectClass")
		switch {
		case hasClass(classes, "groupOfNames"):
			out.Provision.GroupKind = domain.LDAPGroupOfNames
		case hasClass(classes, "groupOfUniqueNames"):
			out.Provision.GroupKind = domain.LDAPGroupOfUniqueNames
		case hasClass(classes, "posixGroup"):
			out.Provision.GroupKind = domain.LDAPPosixGroup
		case hasClass(classes, "group"):
			out.Provision.GroupKind = domain.LDAPADGroup
		}
		var extra []string
		for _, class := range classes {
			if !hasClass([]string{"top", "groupOfNames", "groupOfUniqueNames", "posixGroup", "group"}, class) {
				extra = append(extra, class)
			}
		}
		out.Provision.GroupExtraClasses = strings.Join(extra, ",")
		out.Notes = append(out.Notes, "groups: "+valueOr(out.Provision.GroupKind, "unknown type"))
	}
	return out, nil
}

// attrValues returns an attribute's values, matching the name without regard
// to case: directories differ in how they report attribute names.
func attrValues(entry *ldap.Entry, name string) []string {
	for _, attribute := range entry.Attributes {
		if strings.EqualFold(attribute.Name, name) {
			return attribute.Values
		}
	}
	return nil
}

func attrValue(entry *ldap.Entry, name string) string {
	if values := attrValues(entry, name); len(values) > 0 {
		return values[0]
	}
	return ""
}

func valueOr(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func dnEqual(a, b string) bool {
	left, errLeft := ldap.ParseDN(a)
	right, errRight := ldap.ParseDN(b)
	if errLeft == nil && errRight == nil {
		return left.EqualFold(right)
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

var groupAttrs = []string{"objectClass", "member", "uniqueMember", "memberUid"}

func readEntry(connection *conn, dn string, attrs []string) (*ldap.Entry, error) {
	request := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", attrs, nil)
	result, err := connection.Search(request)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, fmt.Errorf("%s does not exist in the directory", dn)
		}
		return nil, err
	}
	if len(result.Entries) != 1 {
		return nil, fmt.Errorf("%s does not exist in the directory", dn)
	}
	return result.Entries[0], nil
}

// memberChange adds or removes one value of a membership attribute. DN-valued
// attributes (member, uniqueMember) cannot be empty on groupOfNames, so the
// group's own DN is kept as the placeholder, as NativeSSO's own LDAP server
// and the synchronization already do; memberUid may be empty.
func memberChange(connection *conn, entry *ldap.Entry, attr, value string, add bool) error {
	dnValued := !strings.EqualFold(attr, "memberUid")
	same := func(a, b string) bool {
		if dnValued {
			return dnEqual(a, b)
		}
		return a == b
	}
	current := attrValues(entry, attr)
	var present string
	for _, have := range current {
		if same(have, value) {
			present = have
			break
		}
	}
	request := ldap.NewModifyRequest(entry.DN, nil)
	if add {
		if present != "" {
			return nil
		}
		request.Add(attr, []string{value})
		if err := connection.Modify(request); err != nil {
			return fmt.Errorf("adding to %s failed: %w", attr, err)
		}
		if dnValued { // the placeholder is no longer needed once there is a real member
			cleanup := ldap.NewModifyRequest(entry.DN, nil)
			cleanup.Delete(attr, []string{entry.DN})
			for _, have := range current {
				if dnEqual(have, entry.DN) {
					_ = connection.Modify(cleanup)
					break
				}
			}
		}
		return nil
	}
	if present == "" {
		return nil
	}
	if dnValued && len(current) == 1 {
		request.Replace(attr, []string{entry.DN})
	} else {
		request.Delete(attr, []string{present})
	}
	if err := connection.Modify(request); err != nil {
		return fmt.Errorf("removing from %s failed: %w", attr, err)
	}
	return nil
}

// SetGroupMember adds or removes a user in the directory group at groupDN.
// The attribute written follows the group's object classes: member for
// groupOfNames and Active Directory groups, uniqueMember for
// groupOfUniqueNames, memberUid (the username) for posixGroup. A group with
// several of these classes is updated in each.
func SetGroupMember(source domain.LDAPSource, groupDN, username string, add bool) error {
	if !source.WriteGroups {
		return fmt.Errorf("group write-back is disabled for this source")
	}
	if err := Validate(source); err != nil {
		return err
	}
	connection, err := connect(source)
	if err != nil {
		return err
	}
	defer connection.Close()
	// Neither adding to nor removing from a protected group is allowed: an attacker must neither gain nor strip
	// administrative membership. Removing a member from an ordinary group is always allowed, even a protected
	// user (it only revokes privilege), so removal skips the user-protection check.
	if err = checkGroupWritable(source, groupDN, "the directory group"); err != nil {
		return err
	}
	var userEntryDN string
	if add {
		userEntryDN, err = writableUserDN(connection, source, username)
	} else {
		var userEntry *ldap.Entry
		if userEntry, err = lookupUser(connection, source, username); err == nil {
			userEntryDN = userEntry.DN
		}
	}
	if err != nil {
		return err
	}
	entry, err := readEntry(connection, groupDN, groupAttrs)
	if err != nil {
		return err
	}
	classes := attrValues(entry, "objectClass")
	did := false
	if hasClass(classes, "groupOfNames", "group") {
		did = true
		if err = memberChange(connection, entry, "member", userEntryDN, add); err != nil {
			return err
		}
	}
	if hasClass(classes, "groupOfUniqueNames") {
		did = true
		if err = memberChange(connection, entry, "uniqueMember", userEntryDN, add); err != nil {
			return err
		}
	}
	if hasClass(classes, "posixGroup") {
		did = true
		if err = memberChange(connection, entry, "memberUid", username, add); err != nil {
			return err
		}
	}
	if !did {
		attr := valueOr(source.GroupMemberAttr, "member")
		value := userEntryDN
		if strings.EqualFold(attr, "memberUid") {
			value = username
		}
		return memberChange(connection, entry, attr, value, add)
	}
	return nil
}

// SetGroupChild nests or un-nests the directory group childDN in parentDN.
// Only groups that hold DNs can contain groups; a posixGroup cannot.
func SetGroupChild(source domain.LDAPSource, parentDN, childDN string, add bool) error {
	if !source.WriteGroups {
		return fmt.Errorf("group write-back is disabled for this source")
	}
	if err := Validate(source); err != nil {
		return err
	}
	connection, err := connect(source)
	if err != nil {
		return err
	}
	defer connection.Close()
	if err = checkGroupWritable(source, parentDN, "the directory group"); err != nil {
		return err
	}
	if add {
		if err = checkGroupWritable(source, childDN, "the group to nest,"); err != nil {
			return err
		}
	}
	parent, err := readEntry(connection, parentDN, groupAttrs)
	if err != nil {
		return err
	}
	child, err := readEntry(connection, childDN, []string{"objectClass"})
	if err != nil {
		return err
	}
	classes := attrValues(parent, "objectClass")
	switch {
	case hasClass(classes, "groupOfNames", "group"):
		return memberChange(connection, parent, "member", child.DN, add)
	case hasClass(classes, "groupOfUniqueNames"):
		return memberChange(connection, parent, "uniqueMember", child.DN, add)
	}
	return fmt.Errorf("the directory group %s is not a groupOfNames, groupOfUniqueNames or Active Directory group, so it cannot contain other groups", parentDN)
}
