package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"nativesso/internal/domain"
)

func (s *Store) ListLDAPSources(ctx context.Context) ([]domain.LDAPSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,url,start_tls,base_dn,user_base_dn,group_base_dn,user_filter,group_filter,username_attr,email_attr,display_name_attr,group_name_attr,group_member_attr,bind_dn,active,last_status,last_user_count,last_group_count,last_checked_at,created_at FROM ldap_sources ORDER BY lower(name)`)
	if err != nil { return nil, err }
	defer rows.Close()
	var sources []domain.LDAPSource
	for rows.Next() {
		var source domain.LDAPSource
		var checked sql.NullTime
		if err = rows.Scan(&source.ID, &source.Name, &source.URL, &source.StartTLS, &source.BaseDN, &source.UserBaseDN, &source.GroupBaseDN, &source.UserFilter, &source.GroupFilter, &source.UsernameAttr, &source.EmailAttr, &source.DisplayNameAttr, &source.GroupNameAttr, &source.GroupMemberAttr, &source.BindDN, &source.Active, &source.LastStatus, &source.LastUserCount, &source.LastGroupCount, &checked, &source.CreatedAt); err != nil { return nil, err }
		if checked.Valid { value := checked.Time; source.LastCheckedAt = &value }
		sources = append(sources, source)
	}
	return sources, rows.Err()
}

func (s *Store) LDAPSource(ctx context.Context, id string) (domain.LDAPSource, error) {
	var source domain.LDAPSource
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,url,start_tls,base_dn,user_base_dn,group_base_dn,user_filter,group_filter,username_attr,email_attr,display_name_attr,group_name_attr,group_member_attr,bind_dn,bind_password,ca_pem,active,last_status,last_user_count,last_group_count,created_at FROM ldap_sources WHERE id=$1`), id).
		Scan(&source.ID, &source.Name, &source.URL, &source.StartTLS, &source.BaseDN, &source.UserBaseDN, &source.GroupBaseDN, &source.UserFilter, &source.GroupFilter, &source.UsernameAttr, &source.EmailAttr, &source.DisplayNameAttr, &source.GroupNameAttr, &source.GroupMemberAttr, &source.BindDN, &source.BindPassword, &source.CAPEM, &source.Active, &source.LastStatus, &source.LastUserCount, &source.LastGroupCount, &source.CreatedAt)
	return source, err
}

func (s *Store) CreateLDAPSource(ctx context.Context, actorID string, source domain.LDAPSource, remote string) (domain.LDAPSource, error) {
	id, err := randomUUID(); if err != nil { return domain.LDAPSource{}, err }
	source.ID, source.Active = id, true
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO ldap_sources(id,name,url,start_tls,base_dn,user_base_dn,group_base_dn,user_filter,group_filter,username_attr,email_attr,display_name_attr,group_name_attr,group_member_attr,bind_dn,bind_password,ca_pem) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`), source.ID, source.Name, source.URL, source.StartTLS, source.BaseDN, source.UserBaseDN, source.GroupBaseDN, source.UserFilter, source.GroupFilter, source.UsernameAttr, source.EmailAttr, source.DisplayNameAttr, source.GroupNameAttr, source.GroupMemberAttr, source.BindDN, source.BindPassword, source.CAPEM)
	if err != nil { return domain.LDAPSource{}, err }
	_ = s.Audit(ctx, actorID, "ldap_source.created", remote, map[string]any{"source_id": id, "name": source.Name, "url": source.URL})
	return source, nil
}

func (s *Store) RecordLDAPSourceInspection(ctx context.Context, actorID, sourceID string, users, groups int, status, remote string) error {
	now := time.Now().UTC()
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE ldap_sources SET last_status=$1,last_user_count=$2,last_group_count=$3,last_checked_at=$4 WHERE id=$5`), status, users, groups, now, sourceID)
	if err != nil { return err }
	changed, err := result.RowsAffected(); if err != nil { return err }; if changed != 1 { return fmt.Errorf("LDAP source not found") }
	return s.Audit(ctx, actorID, "ldap_source.inspected", remote, map[string]any{"source_id": sourceID, "users": users, "groups": groups, "status": status})
}
