package store

import "context"

// LDAPBindAllowed reports whether a user may bind to the LDAP server under the
// access policy: members of the configured group (nesting counts), or everyone
// when no group is set. A deleted group denies everyone.
func (s *Store) LDAPBindAllowed(ctx context.Context, userID, groupID string) (bool, error) {
	if groupID == "" { return true, nil }
	var n int
	err := s.db.QueryRowContext(ctx, s.query(effectiveGroupsCTE+`SELECT COUNT(*) FROM effective_groups WHERE id=$2`), userID, groupID).Scan(&n)
	return n > 0, err
}
