package ldapsource

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

// Limits on what a synchronization copies from each user entry.
const (
	MaxImportAttributes = 40
	maxValuesPerAttr    = 100
	maxValueBytes       = 8 << 10
)

var attributeName = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(?:\.[0-9]+)+)$`)

// secretAttributes hold credentials or key material. They are never imported: an imported attribute is stored in
// plain text, shown to anyone who can read users, and can be released to applications.
var secretAttributes = map[string]bool{
	"userpassword": true, "unicodepwd": true, "dbcspwd": true, "authpassword": true, "supplementalcredentials": true,
	"ntpwdhistory": true, "lmpwdhistory": true, "pwdhistory": true, "ms-mcs-admpwd": true, "mslaps-password": true,
	"mslaps-encryptedpassword": true, "mslaps-encryptedpasswordhistory": true, "msds-managedpassword": true,
	"msds-managedpasswordpreviouspassword": true, "msds-keycredentiallink": true, "sambantpassword": true,
	"sambalmpassword": true, "sambapasswordhistory": true, "krbprincipalkey": true, "userpkcs12": true,
	"ipanthash": true,
}

// IsSecretAttribute reports whether an attribute (with any ";binary" or other options stripped, in any case)
// carries credentials and must not be imported.
func IsSecretAttribute(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if i := strings.Index(name, ";"); i >= 0 {
		name = name[:i]
	}
	return secretAttributes[name]
}

// ValidAttributeName reports whether name is an LDAP attribute description: a
// name such as givenName or a numeric OID. "dn" is reserved for the entry's
// distinguished name, which is always kept.
func ValidAttributeName(name string) bool {
	return attributeName.MatchString(name) && !strings.EqualFold(name, "dn")
}

// ParseAttributeList reads a list of attribute names separated by spaces,
// commas or new lines, keeping the first spelling of each.
func ParseAttributeList(text string) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	for _, name := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r' || r == '\n' }) {
		if !ValidAttributeName(name) {
			return nil, fmt.Errorf("%q is not an LDAP attribute name", name)
		}
		if IsSecretAttribute(name) {
			return nil, fmt.Errorf("%q holds credentials and cannot be imported", name)
		}
		if key := strings.ToLower(name); !seen[key] {
			seen[key] = true
			names = append(names, name)
		}
	}
	if len(names) > MaxImportAttributes {
		return nil, fmt.Errorf("import at most %d attributes", MaxImportAttributes)
	}
	return names, nil
}

// importedValues returns an entry's values for name as text. Active
// Directory's binary identifiers are written the usual way (objectGUID as a
// GUID, objectSid as S-1-…); other binary values are base64-encoded, and
// values longer than 8 KB (photos, certificates) are left out.
func importedValues(entry *ldap.Entry, name string) []string {
	var raw [][]byte
	for _, attribute := range entry.Attributes {
		if strings.EqualFold(attribute.Name, name) {
			raw = attribute.ByteValues
			break
		}
	}
	var out []string
	for _, value := range raw {
		if len(out) == maxValuesPerAttr {
			break
		}
		if len(value) > maxValueBytes {
			continue
		}
		switch {
		case strings.EqualFold(name, "objectGUID") && len(value) == 16:
			out = append(out, formatGUID(value))
		case strings.EqualFold(name, "objectSid") && len(value) >= 8:
			out = append(out, formatSID(value))
		case utf8.Valid(value):
			if text := strings.TrimSpace(string(value)); text != "" {
				out = append(out, text)
			}
		default:
			out = append(out, base64.StdEncoding.EncodeToString(value))
		}
	}
	return out
}

// formatGUID writes a Microsoft GUID, whose first three fields are little-endian.
func formatGUID(b []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b[0:4]), binary.LittleEndian.Uint16(b[4:6]), binary.LittleEndian.Uint16(b[6:8]), b[8:10], b[10:16])
}

// formatSID writes a security identifier as S-<revision>-<authority>-<sub>….
func formatSID(b []byte) string {
	count := int(b[1])
	if len(b) < 8+4*count {
		return base64.StdEncoding.EncodeToString(b)
	}
	var authority uint64
	for _, x := range b[2:8] {
		authority = authority<<8 | uint64(x)
	}
	parts := []string{"S", strconv.Itoa(int(b[0])), strconv.FormatUint(authority, 10)}
	for i := 0; i < count; i++ {
		parts = append(parts, strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10))
	}
	return strings.Join(parts, "-")
}
