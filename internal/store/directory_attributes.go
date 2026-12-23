package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
)

// Directory attributes: an LDAP source can name extra attributes (givenName,
// title, department, …) that each synchronization copies to the user, so
// applications can receive them as OIDC claims or SAML attributes. The entry's
// DN is always kept, under "dn".

// Mapping sources that read a directory attribute: the first value, or all of
// them (an OIDC array, or one SAML AttributeValue each); the mapping's value
// names the attribute. ldap_dn is the user's distinguished name.
const (
	sourceDirectoryFirst = "ldap_attribute"
	sourceDirectoryAll   = "ldap_attribute_all"
	sourceDirectoryDN    = "ldap_dn"
)

// mappingValue checks the value a mapping source needs: a static value, or an
// attribute name for the directory sources; others take none.
func mappingValue(source, value string) (string, error) {
	value = strings.TrimSpace(value)
	switch source {
	case "static":
		if value == "" {
			return "", fmt.Errorf("a static value is required")
		}
		if len(value) > 1024 {
			return "", fmt.Errorf("static value is too long")
		}
		return value, nil
	case sourceDirectoryFirst, sourceDirectoryAll:
		if !ldapsource.ValidAttributeName(value) {
			return "", fmt.Errorf("name the directory attribute, for example givenName or department")
		}
		return value, nil
	}
	return "", nil
}

func usesDirectory(source string) bool {
	return source == sourceDirectoryFirst || source == sourceDirectoryAll || source == sourceDirectoryDN
}

// saveLDAPImportAttributes stores which attributes a source copies to users.
func (s *Store) saveLDAPImportAttributes(ctx context.Context, tx *sql.Tx, source domain.LDAPSource) error {
	_, err := tx.ExecContext(ctx, s.query(`INSERT INTO ldap_source_attributes(source_id,attributes) VALUES($1,$2) ON CONFLICT(source_id) DO UPDATE SET attributes=$2`), source.ID, strings.Join(source.ImportAttributes, " "))
	return err
}

func (s *Store) loadLDAPImportAttributes(ctx context.Context, source *domain.LDAPSource) error {
	var list string
	err := s.db.QueryRowContext(ctx, s.query(`SELECT attributes FROM ldap_source_attributes WHERE source_id=$1`), source.ID).Scan(&list)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	source.ImportAttributes = strings.Fields(list)
	return err
}

// storeDirectoryAttributes replaces a synchronized user's directory values.
func (s *Store) storeDirectoryAttributes(ctx context.Context, tx *sql.Tx, userID string, user domain.ExternalLDAPUser) error {
	if _, err := tx.ExecContext(ctx, s.query(`DELETE FROM user_directory_attributes WHERE user_id=$1`), userID); err != nil {
		return err
	}
	insert := s.query(`INSERT INTO user_directory_attributes(user_id,name,position,value) VALUES($1,$2,$3,$4)`)
	if _, err := tx.ExecContext(ctx, insert, userID, "dn", 0, strings.TrimSpace(user.DN)); err != nil {
		return err
	}
	for name, values := range user.Attributes {
		if strings.EqualFold(name, "dn") {
			continue
		}
		for i, value := range values {
			if _, err := tx.ExecContext(ctx, insert, userID, name, i, value); err != nil {
				return err
			}
		}
	}
	return nil
}

// UserDirectoryAttributes lists the values copied from a user's directory
// entry, by attribute name; a user from no LDAP source has none.
func (s *Store) UserDirectoryAttributes(ctx context.Context, userID string) ([]domain.DirectoryAttribute, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT name,value FROM user_directory_attributes WHERE user_id=$1 ORDER BY lower(name),position`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.DirectoryAttribute
	for rows.Next() {
		var name, value string
		if err = rows.Scan(&name, &value); err != nil {
			return nil, err
		}
		if n := len(out); n > 0 && out[n-1].Name == name {
			out[n-1].Values = append(out[n-1].Values, value)
			continue
		}
		out = append(out, domain.DirectoryAttribute{Name: name, Values: []string{value}})
	}
	return out, rows.Err()
}
