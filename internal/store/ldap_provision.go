package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
)

// ldapMembershipTarget works out whether a membership change must be written
// to a directory. A group synchronized from an LDAP source is owned by that
// directory: the next synchronization replaces its members, so a change made
// only here would be lost. It returns nil source for a local group.
//
// For removals, a user that is not in the group's directory is only a stale
// local row, so the directory is left alone and the local row is cleaned up.
func (s *Store) ldapMembershipTarget(ctx context.Context, groupID, userID string, add bool) (*domain.LDAPSource, string, string, error) {
	source, groupDN, err := s.ExternalLDAPSourceForGroup(ctx, groupID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", "", nil
	}
	if err != nil {
		return nil, "", "", err
	}
	userSource, err := s.ExternalLDAPSourceForUser(ctx, userID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", "", err
	}
	if err != nil || userSource.ID != source.ID {
		if !add {
			return nil, "", "", nil
		}
		return nil, "", "", fmt.Errorf("this group is managed by LDAP source %q: only users from that directory can be added to it", source.Name)
	}
	if !source.WriteGroups {
		return nil, "", "", fmt.Errorf("this group is managed by LDAP source %q: change its members in the directory, or enable group write-back on the source", source.Name)
	}
	if !source.Active {
		return nil, "", "", fmt.Errorf("LDAP source %q is disabled", source.Name)
	}
	var username string
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT username FROM users WHERE id=$1`), userID).Scan(&username); err != nil {
		return nil, "", "", fmt.Errorf("user not found")
	}
	return &source, groupDN, username, nil
}

// writeLDAPMember applies a membership change to the directory when the group
// belongs to one. It returns the source's ID for the audit trail.
func (s *Store) writeLDAPMember(ctx context.Context, groupID, userID string, add bool) (string, error) {
	source, groupDN, username, err := s.ldapMembershipTarget(ctx, groupID, userID, add)
	if err != nil || source == nil {
		return "", err
	}
	if err = ldapsource.SetGroupMember(*source, groupDN, username, add); err != nil {
		return "", fmt.Errorf("LDAP source %q did not accept the change: %w", source.Name, err)
	}
	return source.ID, nil
}

// writeLDAPChild applies a nesting change to the directory when both groups
// belong to the same one. Nesting a directory group in a local group, or the
// reverse, would be undone by synchronization, so it is refused on add.
func (s *Store) writeLDAPChild(ctx context.Context, parentID, childID string, add bool) (string, error) {
	parent, parentDN, parentErr := s.ExternalLDAPSourceForGroup(ctx, parentID)
	child, childDN, childErr := s.ExternalLDAPSourceForGroup(ctx, childID)
	if errors.Is(parentErr, sql.ErrNoRows) && errors.Is(childErr, sql.ErrNoRows) {
		return "", nil
	}
	if parentErr != nil && !errors.Is(parentErr, sql.ErrNoRows) {
		return "", parentErr
	}
	if childErr != nil && !errors.Is(childErr, sql.ErrNoRows) {
		return "", childErr
	}
	if parentErr != nil || childErr != nil || parent.ID != child.ID {
		if !add {
			return "", nil
		}
		return "", fmt.Errorf("a group managed by an LDAP source can only be nested with groups of the same directory")
	}
	if !parent.WriteGroups {
		return "", fmt.Errorf("these groups are managed by LDAP source %q: change nesting in the directory, or enable group write-back on the source", parent.Name)
	}
	if !parent.Active {
		return "", fmt.Errorf("LDAP source %q is disabled", parent.Name)
	}
	if err := ldapsource.SetGroupChild(parent, parentDN, childDN, add); err != nil {
		return "", fmt.Errorf("LDAP source %q did not accept the change: %w", parent.Name, err)
	}
	return parent.ID, nil
}

// CreateLDAPUser creates a user in a directory and links it, so it can sign in
// at once without waiting for a synchronization. The user's password, when
// given, is set in the directory; NativeSSO keeps no copy.
func (s *Store) CreateLDAPUser(ctx context.Context, actorID, sourceID string, in domain.LDAPNewUser, remote string) error {
	source, err := s.LDAPSource(ctx, sourceID)
	if err != nil {
		return fmt.Errorf("LDAP source not found")
	}
	if !source.Active {
		return fmt.Errorf("LDAP source %q is disabled", source.Name)
	}
	in.Username, in.DisplayName, in.Email = strings.TrimSpace(in.Username), strings.TrimSpace(in.DisplayName), strings.TrimSpace(in.Email)
	if in.Username == "" {
		return fmt.Errorf("username is required")
	}
	if in.DisplayName == "" {
		in.DisplayName = in.Username
	}
	if in.Email != "" {
		if address, mailErr := mail.ParseAddress(in.Email); mailErr != nil || address.Address != in.Email {
			return fmt.Errorf("email address is not valid")
		}
	}
	var taken int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(username)=lower($1)`), in.Username).Scan(&taken); err != nil {
		return err
	}
	if taken != 0 {
		return fmt.Errorf("a user named %q already exists", in.Username)
	}
	if emailUsed, takenErr := emailTakenByOther(ctx, s.db, s, in.Email, ""); takenErr != nil {
		return takenErr
	} else if emailUsed {
		return fmt.Errorf("email address %q is already used by another account", in.Email)
	}
	dn, err := ldapsource.CreateUser(source, in)
	if err != nil {
		return fmt.Errorf("LDAP source %q did not create the user: %w", source.Name, err)
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,email,display_name,password_hash,active) VALUES($1,$2,$3,$4,$5,true)`), id, in.Username, in.Email, in.DisplayName, unusablePasswordHash); err != nil {
		return fmt.Errorf("user created in the directory as %s but not saved here (the next synchronization imports it): %w", dn, err)
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO external_ldap_users(source_id,external_dn,user_id) VALUES($1,$2,$3)`), sourceID, strings.ToLower(dn), id); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "ldap_source.user_created", remote, map[string]any{"source_id": sourceID, "user_id": id, "username": in.Username, "dn": dn})
}

// CreateLDAPGroup creates a group in a directory and links it.
func (s *Store) CreateLDAPGroup(ctx context.Context, actorID, sourceID string, in domain.LDAPNewGroup, remote string) error {
	source, err := s.LDAPSource(ctx, sourceID)
	if err != nil {
		return fmt.Errorf("LDAP source not found")
	}
	if !source.Active {
		return fmt.Errorf("LDAP source %q is disabled", source.Name)
	}
	in.Name, in.Description = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description)
	if in.Name == "" {
		return fmt.Errorf("group name is required")
	}
	var taken int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM groups WHERE lower(name)=lower($1)`), in.Name).Scan(&taken); err != nil {
		return err
	}
	if taken != 0 {
		return fmt.Errorf("a group named %q already exists", in.Name)
	}
	dn, _, err := ldapsource.CreateGroup(source, in)
	if err != nil {
		return fmt.Errorf("LDAP source %q did not create the group: %w", source.Name, err)
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO groups(id,name) VALUES($1,$2)`), id, in.Name); err != nil {
		return fmt.Errorf("group created in the directory as %s but not saved here (the next synchronization imports it): %w", dn, err)
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO group_profiles(group_id,description) VALUES($1,$2)`), id, in.Description); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO external_ldap_groups(source_id,external_dn,group_id) VALUES($1,$2,$3)`), sourceID, strings.ToLower(dn), id); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "ldap_source.group_created", remote, map[string]any{"source_id": sourceID, "group_id": id, "name": in.Name, "dn": dn})
}

// DetectLDAPSource learns the creation options from the entries already in the
// directory and saves them on the source. The creation switches are unchanged.
// It returns a short description of what was found.
func (s *Store) DetectLDAPSource(ctx context.Context, actorID, sourceID, remote string) ([]string, error) {
	source, err := s.LDAPSource(ctx, sourceID)
	if err != nil {
		return nil, fmt.Errorf("LDAP source not found")
	}
	found, err := ldapsource.Detect(source)
	if err != nil {
		return nil, err
	}
	source.Provision = found.Provision
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = s.saveLDAPProvisioning(ctx, tx, source); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	_ = s.Audit(ctx, actorID, "ldap_source.detected", remote, map[string]any{"source_id": sourceID, "user_classes": found.Provision.UserClasses, "group_kind": found.Provision.GroupKind})
	return found.Notes, nil
}
