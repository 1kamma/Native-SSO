package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// LDAPBindAllowed reports whether a user may bind to the LDAP server under the
// access policy: members of the configured group (nesting counts), or everyone
// when no group is set. A deleted group denies everyone.
func (s *Store) LDAPBindAllowed(ctx context.Context, userID, groupID string) (bool, error) {
	if groupID == "" {
		return true, nil
	}
	var n int
	err := s.db.QueryRowContext(ctx, s.query(effectiveGroupsCTE+`SELECT COUNT(*) FROM effective_groups WHERE id=$2`), userID, groupID).Scan(&n)
	return n > 0, err
}

// LDAPCredentialVersion is a fingerprint of the user's stored password hash. It changes when the password does, so
// the LDAP server can stop a connection that was bound with the old one.
func (s *Store) LDAPCredentialVersion(ctx context.Context, userID string) (string, error) {
	var hash string
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT password_hash FROM users WHERE id=$1`), userID).Scan(&hash); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(sum[:]), nil
}
