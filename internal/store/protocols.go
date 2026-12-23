package store

import (
	"context"

	"nativesso/internal/domain"
)

func (s *Store) DirectorySnapshot(ctx context.Context) (domain.DirectorySnapshot, error) {
	users, err := s.ListUsers(ctx)
	if err != nil {
		return domain.DirectorySnapshot{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,name FROM groups ORDER BY lower(name)`)
	if err != nil {
		return domain.DirectorySnapshot{}, err
	}
	var groups []domain.LDAPGroup
	for rows.Next() {
		var group domain.LDAPGroup
		if err = rows.Scan(&group.ID, &group.Name); err != nil {
			rows.Close()
			return domain.DirectorySnapshot{}, err
		}
		groups = append(groups, group)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return domain.DirectorySnapshot{}, err
	}
	rows.Close()
	for index := range groups {
		members, queryErr := s.db.QueryContext(ctx, s.query(`SELECT u.username FROM group_memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=$1 AND u.active=true ORDER BY lower(u.username)`), groups[index].ID)
		if queryErr != nil {
			return domain.DirectorySnapshot{}, queryErr
		}
		for members.Next() {
			var username string
			if queryErr = members.Scan(&username); queryErr != nil {
				members.Close()
				return domain.DirectorySnapshot{}, queryErr
			}
			groups[index].Members = append(groups[index].Members, username)
		}
		queryErr = members.Err()
		members.Close()
		if queryErr != nil {
			return domain.DirectorySnapshot{}, queryErr
		}
		children, queryErr := s.db.QueryContext(ctx, s.query(`SELECT g.name FROM group_parents p JOIN groups g ON g.id=p.child_group_id WHERE p.parent_group_id=$1 ORDER BY lower(g.name)`), groups[index].ID)
		if queryErr != nil {
			return domain.DirectorySnapshot{}, queryErr
		}
		for children.Next() {
			var name string
			if queryErr = children.Scan(&name); queryErr != nil {
				children.Close()
				return domain.DirectorySnapshot{}, queryErr
			}
			groups[index].Children = append(groups[index].Children, name)
		}
		queryErr = children.Err()
		children.Close()
		if queryErr != nil {
			return domain.DirectorySnapshot{}, queryErr
		}
	}
	return domain.DirectorySnapshot{Users: users, Groups: groups}, nil
}
