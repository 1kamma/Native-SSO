package store

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// MaxUsernameLength bounds a username in characters.
const MaxUsernameLength = 256

// NormalizeUsername returns the canonical form of a username that arrives from outside (a directory, a SCIM
// provider, a RADIUS server): trimmed, in Unicode normal form C, and free of control and invisible characters.
// "bob", "bob " and "bob\u200b" would otherwise become three accounts that look identical to people and to
// administrators, and an attacker could register a look-alike of an existing name.
func NormalizeUsername(name string) (string, error) {
	name = norm.NFC.String(strings.TrimSpace(name))
	if name == "" {
		return "", fmt.Errorf("a username is required")
	}
	if utf8.RuneCountInString(name) > MaxUsernameLength {
		return "", fmt.Errorf("a username may have at most %d characters", MaxUsernameLength)
	}
	for _, r := range name {
		switch {
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			return "", fmt.Errorf("a username may not contain control or invisible characters")
		case r == unicode.ReplacementChar:
			return "", fmt.Errorf("a username is not valid UTF-8")
		}
	}
	return name, nil
}
