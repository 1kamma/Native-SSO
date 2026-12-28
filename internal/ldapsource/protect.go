package ldapsource

import (
	"fmt"
	"sort"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"nativesso/internal/domain"
)

// MaxProtectedEntries bounds each of a source's protected DN and protected group lists.
const MaxProtectedEntries = 100

// maxGroupReads bounds the directory reads spent resolving protected groups for one write.
const maxGroupReads = 200

// ParseDNList reads a list of DNs separated by new lines or semicolons (a DN contains commas itself), validates
// each and keeps the first spelling of each distinct DN.
func ParseDNList(text string) ([]string, error) {
	var dns []string
	seen := map[string]bool{}
	for _, item := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ';' }) {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		key, err := dnKey(item)
		if err != nil {
			return nil, fmt.Errorf("%q is not a valid DN", item)
		}
		if !seen[key] {
			seen[key] = true
			dns = append(dns, item)
		}
	}
	if len(dns) > MaxProtectedEntries {
		return nil, fmt.Errorf("list at most %d DNs", MaxProtectedEntries)
	}
	return dns, nil
}

func validateProtection(source domain.LDAPSource) error {
	for label, list := range map[string][]string{"protected DN": source.ProtectedDNs, "protected group": source.ProtectedGroups} {
		if len(list) > MaxProtectedEntries {
			return fmt.Errorf("list at most %d DNs for the %ss", MaxProtectedEntries, label)
		}
		for _, dn := range list {
			if _, err := dnKey(dn); err != nil {
				return fmt.Errorf("%s %q is not a valid DN", label, dn)
			}
		}
	}
	return nil
}

// dnKey is the normalised form of a DN: attribute types and values lower-cased, whitespace trimmed.
func dnKey(dn string) (string, error) {
	parsed, err := ldap.ParseDN(strings.TrimSpace(dn))
	if err != nil || len(parsed.RDNs) == 0 {
		return "", fmt.Errorf("invalid DN")
	}
	return rdnKey(parsed.RDNs), nil
}

func rdnKey(rdns []*ldap.RelativeDN) string {
	parts := make([]string, len(rdns))
	for i, rdn := range rdns {
		attrs := make([]string, len(rdn.Attributes))
		for j, a := range rdn.Attributes {
			attrs[j] = strings.ToLower(a.Type) + "=" + strings.ToLower(strings.TrimSpace(a.Value))
		}
		sort.Strings(attrs) // multi-valued RDNs are unordered
		parts[i] = strings.Join(attrs, "+")
	}
	return strings.Join(parts, "\x00")
}

// dnWithin reports whether dn is root or lies beneath it, ignoring case and spacing.
func dnWithin(dn, root string) bool {
	d, err1 := ldap.ParseDN(strings.TrimSpace(dn))
	r, err2 := ldap.ParseDN(strings.TrimSpace(root))
	if err1 != nil || err2 != nil || len(r.RDNs) == 0 || len(d.RDNs) < len(r.RDNs) {
		return false
	}
	return rdnKey(d.RDNs[len(d.RDNs)-len(r.RDNs):]) == rdnKey(r.RDNs)
}

// configuredProtection reports whether the source's own lists protect an entry: it is one of the protected DNs
// or beneath one, or it is a member, direct or through nested groups, of a protected group.
func configuredProtection(connection *conn, source domain.LDAPSource, entry *ldap.Entry, username string) (bool, error) {
	for _, root := range source.ProtectedDNs {
		if dnWithin(entry.DN, root) {
			return true, nil
		}
	}
	if len(source.ProtectedGroups) == 0 {
		return false, nil
	}
	for _, group := range entry.GetEqualFoldAttributeValues("memberOf") {
		for _, protected := range source.ProtectedGroups {
			if dnEqual(group, protected) {
				return true, nil
			}
		}
	}
	// Read each protected group and follow members that sit under the group base DN, which may be nested groups.
	visited := map[string]bool{}
	var queue []string
	enqueue := func(dn string) {
		if key, err := dnKey(dn); err == nil && !visited[key] {
			visited[key] = true
			queue = append(queue, dn)
		}
	}
	for _, group := range source.ProtectedGroups {
		enqueue(group)
	}
	attributes := []string{"member", "uniqueMember", "memberUid"}
	if configured := strings.TrimSpace(source.GroupMemberAttr); configured != "" {
		attributes = append(attributes, configured)
	}
	for reads := 0; len(queue) > 0; reads++ {
		if reads >= maxGroupReads {
			return false, fmt.Errorf("the protected groups are too large to resolve: write-back refused")
		}
		group := queue[0]
		queue = queue[1:]
		request := ldap.NewSearchRequest(group, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", attributes, nil)
		result, err := connection.Search(request)
		if err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				continue
			}
			return false, fmt.Errorf("could not read protected group %s, write-back refused: %w", group, err)
		}
		for _, found := range result.Entries {
			for _, attribute := range attributes {
				for _, value := range found.GetEqualFoldAttributeValues(attribute) {
					if strings.EqualFold(attribute, "memberUid") {
						if strings.EqualFold(value, username) {
							return true, nil
						}
						continue
					}
					if dnEqual(value, entry.DN) {
						return true, nil
					}
					if dnWithin(value, source.GroupBaseDN) {
						enqueue(value)
					}
				}
			}
		}
	}
	return false, nil
}

// protectedGroupReason says why the directory group at dn must not be written (members added or removed, or
// groups nested into it), or "" when it may be. A group is protected when it is one of the source's protected
// groups, lies beneath a protected DN, or carries the name of a well-known administrative group (the built-in
// heuristic). Without this a write_groups admin could add themselves to a directory admin group.
func protectedGroupReason(source domain.LDAPSource, dn string) string {
	for _, root := range source.ProtectedDNs {
		if dnWithin(dn, root) {
			return "lies under a protected DN"
		}
	}
	for _, group := range source.ProtectedGroups {
		if dnEqual(dn, group) {
			return "is a protected group"
		}
	}
	if parsed, err := ldap.ParseDN(strings.TrimSpace(dn)); err == nil && len(parsed.RDNs) > 0 && len(parsed.RDNs[0].Attributes) > 0 {
		if protectedGroupNames[strings.ToLower(strings.TrimSpace(parsed.RDNs[0].Attributes[0].Value))] {
			return "has the name of a built-in administrative group"
		}
	}
	return ""
}

// checkGroupWritable refuses a write to a protected directory group. what names the role of the group in the
// message.
func checkGroupWritable(source domain.LDAPSource, dn, what string) error {
	if reason := protectedGroupReason(source, dn); reason != "" {
		return fmt.Errorf("%s %s %s: change it in the directory", what, dn, reason)
	}
	return nil
}

// checkCreateAllowed refuses creating an entry at dn when it would lie under a protected DN.
func checkCreateAllowed(source domain.LDAPSource, dn string) error {
	for _, root := range source.ProtectedDNs {
		if dnWithin(dn, root) {
			return fmt.Errorf("cannot create %s: it would lie under the protected DN %s", dn, root)
		}
	}
	return nil
}
