package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/radiussource"
)

func (s *Store) ListRADIUSSources(ctx context.Context) ([]domain.RADIUSSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,server_address,timeout_seconds,jit_provision,active,last_status,last_checked_at,created_at FROM radius_sources ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sources []domain.RADIUSSource
	for rows.Next() {
		var source domain.RADIUSSource
		var checked sql.NullTime
		if err = rows.Scan(&source.ID, &source.Name, &source.Server, &source.TimeoutSecs, &source.JITProvision, &source.Active, &source.LastStatus, &checked, &source.CreatedAt); err != nil {
			return nil, err
		}
		if checked.Valid {
			value := checked.Time
			source.LastCheckedAt = &value
		}
		sources = append(sources, source)
	}
	return sources, rows.Err()
}

func (s *Store) RADIUSSource(ctx context.Context, id string) (domain.RADIUSSource, error) {
	var source domain.RADIUSSource
	err := s.db.QueryRowContext(ctx, s.query(`SELECT id,name,server_address,shared_secret,timeout_seconds,jit_provision,active,last_status,created_at FROM radius_sources WHERE id=$1`), id).
		Scan(&source.ID, &source.Name, &source.Server, &source.Secret, &source.TimeoutSecs, &source.JITProvision, &source.Active, &source.LastStatus, &source.CreatedAt)
	if err == nil {
		source.Secret, err = s.openSecret("RADIUS source:"+source.ID, source.Secret)
	}
	return source, err
}

func (s *Store) CreateRADIUSSource(ctx context.Context, actorID string, source domain.RADIUSSource, remote string) (domain.RADIUSSource, error) {
	id, err := randomUUID()
	if err != nil {
		return domain.RADIUSSource{}, err
	}
	source.ID, source.Active = id, true
	stored, err := s.sealSecret("RADIUS source:"+source.ID, source.Secret)
	if err != nil {
		return domain.RADIUSSource{}, err
	}
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO radius_sources(id,name,server_address,shared_secret,timeout_seconds,jit_provision) VALUES($1,$2,$3,$4,$5,$6)`), source.ID, source.Name, source.Server, stored, source.TimeoutSecs, source.JITProvision)
	if err != nil {
		return domain.RADIUSSource{}, err
	}
	_ = s.Audit(ctx, actorID, "radius_source.created", remote, map[string]any{"source_id": id, "name": source.Name, "server": source.Server})
	return source, nil
}

func (s *Store) UpdateRADIUSSource(ctx context.Context, actorID string, source domain.RADIUSSource, remote string) error {
	// The RADIUS server decides the password of every account linked to the source (see LinkRADIUSUser).
	if existing, err := s.RADIUSSource(ctx, source.ID); err == nil && !strings.EqualFold(strings.TrimSpace(existing.Server), strings.TrimSpace(source.Server)) {
		if linked, lerr := s.sourceLinksAdministrator(ctx, "external_radius_users", source.ID); lerr != nil {
			return lerr
		} else if linked {
			if err = s.requireAdminActor(ctx); err != nil {
				return fmt.Errorf("an administrator is signed in through this source: only an administrator may change its server")
			}
		}
	}
	stored, err := s.sealSecret("RADIUS source:"+source.ID, source.Secret)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE radius_sources SET name=$1,server_address=$2,shared_secret=$3,timeout_seconds=$4,jit_provision=$5,active=$6,last_status=$7 WHERE id=$8`), source.Name, source.Server, stored, source.TimeoutSecs, source.JITProvision, source.Active, "configuration changed; test required", source.ID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("RADIUS source not found")
	}
	return s.Audit(ctx, actorID, "radius_source.updated", remote, map[string]any{"source_id": source.ID, "name": source.Name, "server": source.Server})
}

func (s *Store) RecordRADIUSSourceTest(ctx context.Context, actorID, sourceID, status, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE radius_sources SET last_status=$1,last_checked_at=$2 WHERE id=$3`), status, time.Now().UTC(), sourceID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("RADIUS source not found")
	}
	return s.Audit(ctx, actorID, "radius_source.tested", remote, map[string]any{"source_id": sourceID, "status": status})
}

func (s *Store) ExternalRADIUSSourceForUser(ctx context.Context, userID string) (domain.RADIUSSource, error) {
	var source domain.RADIUSSource
	err := s.db.QueryRowContext(ctx, s.query(`SELECT s.id,s.name,s.server_address,s.shared_secret,s.timeout_seconds,s.jit_provision,s.active,s.last_status,s.created_at FROM radius_sources s JOIN external_radius_users e ON e.source_id=s.id WHERE e.user_id=$1`), userID).
		Scan(&source.ID, &source.Name, &source.Server, &source.Secret, &source.TimeoutSecs, &source.JITProvision, &source.Active, &source.LastStatus, &source.CreatedAt)
	if err == nil {
		source.Secret, err = s.openSecret("RADIUS source:"+source.ID, source.Secret)
	}
	return source, err
}

func (s *Store) ActiveJITRADIUSSources(ctx context.Context) ([]domain.RADIUSSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,server_address,shared_secret,timeout_seconds,jit_provision,active,last_status,created_at FROM radius_sources WHERE active=true AND jit_provision=true ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sources []domain.RADIUSSource
	for rows.Next() {
		var source domain.RADIUSSource
		if err = rows.Scan(&source.ID, &source.Name, &source.Server, &source.Secret, &source.TimeoutSecs, &source.JITProvision, &source.Active, &source.LastStatus, &source.CreatedAt); err != nil {
			return nil, err
		}
		if source.Secret, err = s.openSecret("RADIUS source:"+source.ID, source.Secret); err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}
	return sources, rows.Err()
}

func (s *Store) ProvisionRADIUSUser(ctx context.Context, sourceID, username string) (domain.User, error) {
	username, nameErr := NormalizeUsername(username)
	if nameErr != nil {
		return domain.User{}, nameErr
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.User{}, err
	}
	defer tx.Rollback()
	var count int
	if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM users WHERE lower(username)=lower($1)`), username).Scan(&count); err != nil {
		return domain.User{}, err
	}
	if count != 0 {
		return domain.User{}, fmt.Errorf("a local username already exists")
	}
	id, err := randomUUID()
	if err != nil {
		return domain.User{}, err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO users(id,username,display_name,password_hash,active) VALUES($1,$2,$3,$4,true)`), id, username, username, unusablePasswordHash); err != nil {
		return domain.User{}, err
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO external_radius_users(source_id,user_id) VALUES($1,$2)`), sourceID, id); err != nil {
		return domain.User{}, err
	}
	if err = tx.Commit(); err != nil {
		return domain.User{}, err
	}
	return domain.User{ID: id, Username: username, DisplayName: username, Active: true}, nil
}

func (s *Store) LinkRADIUSUser(ctx context.Context, actorID, sourceID, userID, remote string) error {
	// The RADIUS server then decides this user's password, so linking an account that holds more rights than the
	// actor would let them sign in as it.
	if err := s.requireAffectsUser(ctx, userID); err != nil {
		return err
	}
	var ldapLinks int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM external_ldap_users WHERE user_id=$1`), userID).Scan(&ldapLinks); err != nil {
		return err
	}
	if ldapLinks != 0 {
		return fmt.Errorf("an LDAP-synchronized user cannot also use a RADIUS source")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO external_radius_users(source_id,user_id) VALUES($1,$2)`), sourceID, userID); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "radius_source.user_linked", remote, map[string]any{"source_id": sourceID, "user_id": userID})
}

const (
	radiusSourceChallengeLifetime = 3 * time.Minute
	maxRADIUSSourceRounds         = 3
)

// storeRADIUSChallenge remembers a pending challenge and returns its one-time token.
func (s *Store) storeRADIUSChallenge(ctx context.Context, sourceID, username, userID string, out radiussource.Outcome, rounds int) (*domain.RADIUSChallenge, error) {
	if rounds > maxRADIUSSourceRounds {
		return nil, fmt.Errorf("too many challenge rounds")
	}
	token, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	message := out.Message
	if message == "" {
		message = "Enter your authentication code"
	}
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO radius_source_challenges(token_hash,source_id,username,user_id,state,message,rounds,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`),
		hash(token), sourceID, username, userID, base64.StdEncoding.EncodeToString(out.State), message, rounds, time.Now().UTC().Add(radiusSourceChallengeLifetime)); err != nil {
		return nil, err
	}
	return &domain.RADIUSChallenge{Token: token, Message: message}, nil
}

// ContinueRADIUSChallenge sends the user's answer to the external server with the
// stored State. Each token works once, so a wrong answer ends the attempt and the
// user must start again from the password. It returns the user (accept), a new
// challenge (the server asked again) or an error (reject), plus the username for
// failure accounting.
func (s *Store) ContinueRADIUSChallenge(ctx context.Context, token, answer string) (domain.User, *domain.RADIUSChallenge, string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.User{}, nil, "", err
	}
	defer tx.Rollback()
	var sourceID, username, userID, state string
	var rounds int
	var expires time.Time
	if err = tx.QueryRowContext(ctx, s.query(`SELECT source_id,username,user_id,state,rounds,expires_at FROM radius_source_challenges WHERE token_hash=$1`), hash(token)).Scan(&sourceID, &username, &userID, &state, &rounds, &expires); err != nil {
		return domain.User{}, nil, "", fmt.Errorf("the verification request expired; sign in again")
	}
	result, err := tx.ExecContext(ctx, s.query(`DELETE FROM radius_source_challenges WHERE token_hash=$1`), hash(token))
	if err != nil {
		return domain.User{}, nil, "", err
	}
	if n, _ := result.RowsAffected(); n != 1 || !expires.After(time.Now().UTC()) {
		return domain.User{}, nil, "", fmt.Errorf("the verification request expired; sign in again")
	}
	if err = tx.Commit(); err != nil {
		return domain.User{}, nil, "", err
	}

	source, err := s.RADIUSSource(ctx, sourceID)
	if err != nil || !source.Active {
		return domain.User{}, nil, username, fmt.Errorf("invalid credentials")
	}
	raw, err := base64.StdEncoding.DecodeString(state)
	if err != nil {
		return domain.User{}, nil, username, err
	}
	out, err := radiussource.Exchange(source, username, strings.TrimSpace(answer), raw)
	if err != nil {
		return domain.User{}, nil, username, fmt.Errorf("invalid credentials")
	}
	switch out.Code {
	case radiussource.Challenge:
		ch, cerr := s.storeRADIUSChallenge(ctx, sourceID, username, userID, out, rounds+1)
		if cerr != nil {
			return domain.User{}, nil, username, fmt.Errorf("invalid credentials")
		}
		return domain.User{}, ch, username, nil
	case radiussource.Accept:
		if userID == "" {
			provisioned, perr := s.ProvisionRADIUSUser(ctx, sourceID, username)
			if perr != nil {
				return domain.User{}, nil, username, fmt.Errorf("invalid credentials")
			}
			_ = s.Audit(ctx, provisioned.ID, "radius_source.user_provisioned", "", map[string]any{"source_id": sourceID})
			return provisioned, nil, username, nil
		}
		var user domain.User
		if err = s.db.QueryRowContext(ctx, s.query(`SELECT id,username,email,display_name,is_admin,active,created_at FROM users WHERE id=$1 AND active=true`), userID).Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.IsAdmin, &user.Active, &user.CreatedAt); err != nil {
			return domain.User{}, nil, username, fmt.Errorf("invalid credentials")
		}
		return user, nil, username, nil
	}
	return domain.User{}, nil, username, fmt.Errorf("invalid credentials")
}
