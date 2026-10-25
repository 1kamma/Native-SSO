package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"nativesso/internal/domain"
)

func (s *Store) ListRADIUSSources(ctx context.Context) ([]domain.RADIUSSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,server_address,timeout_seconds,jit_provision,active,last_status,last_checked_at,created_at FROM radius_sources ORDER BY lower(name)`)
	if err != nil { return nil, err }; defer rows.Close()
	var sources []domain.RADIUSSource
	for rows.Next() {
		var source domain.RADIUSSource; var checked sql.NullTime
		if err = rows.Scan(&source.ID, &source.Name, &source.Server, &source.TimeoutSecs, &source.JITProvision, &source.Active, &source.LastStatus, &checked, &source.CreatedAt); err != nil { return nil, err }
		if checked.Valid { value := checked.Time; source.LastCheckedAt = &value }; sources = append(sources, source)
	}
	return sources, rows.Err()
}

func (s *Store) RADIUSSource(ctx context.Context, id string) (domain.RADIUSSource, error) {
	var source domain.RADIUSSource
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,server_address,shared_secret,timeout_seconds,jit_provision,active,last_status,created_at FROM radius_sources WHERE id=$1`), id).
		Scan(&source.ID, &source.Name, &source.Server, &source.Secret, &source.TimeoutSecs, &source.JITProvision, &source.Active, &source.LastStatus, &source.CreatedAt)
	return source, err
}

func (s *Store) CreateRADIUSSource(ctx context.Context, actorID string, source domain.RADIUSSource, remote string) (domain.RADIUSSource, error) {
	id, err := randomUUID(); if err != nil { return domain.RADIUSSource{}, err }; source.ID, source.Active = id, true
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO radius_sources(id,name,server_address,shared_secret,timeout_seconds,jit_provision) VALUES($1,$2,$3,$4,$5,$6)`), source.ID, source.Name, source.Server, source.Secret, source.TimeoutSecs, source.JITProvision)
	if err != nil { return domain.RADIUSSource{}, err }
	_ = s.Audit(ctx, actorID, "radius_source.created", remote, map[string]any{"source_id": id, "name": source.Name, "server": source.Server})
	return source, nil
}

func (s *Store) UpdateRADIUSSource(ctx context.Context, actorID string, source domain.RADIUSSource, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE radius_sources SET name=$1,server_address=$2,shared_secret=$3,timeout_seconds=$4,jit_provision=$5,active=$6,last_status=$7 WHERE id=$8`), source.Name, source.Server, source.Secret, source.TimeoutSecs, source.JITProvision, source.Active, "configuration changed; test required", source.ID)
	if err != nil { return err }; changed, err := result.RowsAffected(); if err != nil { return err }; if changed != 1 { return fmt.Errorf("RADIUS source not found") }
	return s.Audit(ctx, actorID, "radius_source.updated", remote, map[string]any{"source_id": source.ID, "name": source.Name, "server": source.Server})
}

func (s *Store) RecordRADIUSSourceTest(ctx context.Context, actorID, sourceID, status, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE radius_sources SET last_status=$1,last_checked_at=$2 WHERE id=$3`), status, time.Now().UTC(), sourceID)
	if err != nil { return err }; changed, err := result.RowsAffected(); if err != nil { return err }; if changed != 1 { return fmt.Errorf("RADIUS source not found") }
	return s.Audit(ctx, actorID, "radius_source.tested", remote, map[string]any{"source_id": sourceID, "status": status})
}

func (s *Store) ExternalRADIUSSourceForUser(ctx context.Context, userID string) (domain.RADIUSSource, error) {
	var source domain.RADIUSSource
	err := s.db.QueryRowContext(ctx, s.query(`SELECT s.id,s.name,s.server_address,s.shared_secret,s.timeout_seconds,s.jit_provision,s.active,s.last_status,s.created_at FROM radius_sources s JOIN external_radius_users e ON e.source_id=s.id WHERE e.user_id=$1`), userID).
		Scan(&source.ID, &source.Name, &source.Server, &source.Secret, &source.TimeoutSecs, &source.JITProvision, &source.Active, &source.LastStatus, &source.CreatedAt)
	return source, err
}

func (s *Store) ActiveJITRADIUSSources(ctx context.Context) ([]domain.RADIUSSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,server_address,shared_secret,timeout_seconds,jit_provision,active,last_status,created_at FROM radius_sources WHERE active=true AND jit_provision=true ORDER BY lower(name)`)
	if err != nil { return nil, err }; defer rows.Close()
	var sources []domain.RADIUSSource
	for rows.Next() { var source domain.RADIUSSource; if err = rows.Scan(&source.ID, &source.Name, &source.Server, &source.Secret, &source.TimeoutSecs, &source.JITProvision, &source.Active, &source.LastStatus, &source.CreatedAt); err != nil { return nil, err }; sources = append(sources, source) }
	return sources, rows.Err()
}

func (s *Store) ProvisionRADIUSUser(ctx context.Context, sourceID, username string) (domain.User, error) {
	tx, err := s.db.BeginTx(ctx, nil); if err != nil { return domain.User{}, err }; defer tx.Rollback()
	var count int; if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(username)=lower($1)`), username).Scan(&count); err != nil { return domain.User{}, err }
	if count != 0 { return domain.User{}, fmt.Errorf("a local username already exists") }
	id, err := randomUUID(); if err != nil { return domain.User{}, err }
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,display_name,password_hash,active) VALUES($1,$2,$3,$4,true)`), id, username, username, s.dummyHash); err != nil { return domain.User{}, err }
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO external_radius_users(source_id,user_id) VALUES($1,$2)`), sourceID, id); err != nil { return domain.User{}, err }
	if err = tx.Commit(); err != nil { return domain.User{}, err }
	return domain.User{ID: id, Username: username, DisplayName: username, Active: true}, nil
}

func (s *Store) LinkRADIUSUser(ctx context.Context, actorID, sourceID, userID, remote string) error {
	var ldapLinks int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM external_ldap_users WHERE user_id=$1`), userID).Scan(&ldapLinks); err != nil { return err }
	if ldapLinks != 0 { return fmt.Errorf("an LDAP-synchronized user cannot also use a RADIUS source") }
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO external_radius_users(source_id,user_id) VALUES($1,$2)`), sourceID, userID); err != nil { return err }
	return s.Audit(ctx, actorID, "radius_source.user_linked", remote, map[string]any{"source_id": sourceID, "user_id": userID})
}
