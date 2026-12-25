package store

import (
	"context"
	"database/sql"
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

// nameFoldKey is the form in which two user or group names count as the same: compatibility-normalized (so
// look-alikes such as U+212A KELVIN SIGN become "K") and lower-cased the way the LDAP server's matcher does. The
// database's own lower() and NOCASE are ASCII-only on SQLite and absent on PostgreSQL UNIQUE, so they are not enough.
func nameFoldKey(name string) string {
	return strings.ToLower(norm.NFKC.String(strings.TrimSpace(name)))
}

// nameTaken reports whether another row of table (users or groups) has a name that folds to the same key.
func nameTaken(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, table, column, name, excludeID string) (bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, `+column+` FROM `+table)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	key := nameFoldKey(name)
	for rows.Next() {
		var id, other string
		if err = rows.Scan(&id, &other); err != nil {
			return false, err
		}
		if id != excludeID && nameFoldKey(other) == key {
			return true, nil
		}
	}
	return false, rows.Err()
}
