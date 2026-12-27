package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"

	"nativesso/internal/domain"
)

func (s *Store) RADIUSSettings(ctx context.Context, defaults domain.RADIUSSettings) (domain.RADIUSSettings, error) {
	settings := defaults
	err := s.db.QueryRowContext(ctx, `SELECT listen_address FROM radius_settings WHERE id=1`).Scan(&settings.ListenAddress)
	if err == nil {
		return settings, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return domain.RADIUSSettings{}, err
	}
	return defaults, nil
}

func (s *Store) UpdateRADIUSSettings(ctx context.Context, actorID string, settings domain.RADIUSSettings, remote string) error {
	statement := `INSERT INTO radius_settings(id,listen_address,updated_at) VALUES(1,$1,CURRENT_TIMESTAMP)
        ON CONFLICT(id) DO UPDATE SET listen_address=excluded.listen_address,updated_at=CURRENT_TIMESTAMP`
	if _, err := s.db.ExecContext(ctx, s.query(statement), settings.ListenAddress); err != nil {
		return fmt.Errorf("save RADIUS settings: %w", err)
	}
	return s.Audit(ctx, actorID, "radius.settings_updated", remote, map[string]any{"listen_address": settings.ListenAddress})
}

func (s *Store) ListRADIUSClients(ctx context.Context) ([]domain.RADIUSClient, error) {
	return s.radiusClients(ctx, false)
}

func (s *Store) ActiveRADIUSClients(ctx context.Context) ([]domain.RADIUSClient, error) {
	return s.radiusClients(ctx, true)
}

func (s *Store) radiusClients(ctx context.Context, includeSecrets bool) ([]domain.RADIUSClient, error) {
	secret := "''"
	where := ""
	if includeSecrets {
		secret, where = "shared_secret", " WHERE active=true"
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,network,`+secret+`,allow_pap,allow_accounting,active,created_at FROM radius_clients`+where+` ORDER BY lower(name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var clients []domain.RADIUSClient
	for rows.Next() {
		var client domain.RADIUSClient
		if err = rows.Scan(&client.ID, &client.Name, &client.Network, &client.Secret, &client.AllowPAP, &client.AllowAccounting, &client.Active, &client.CreatedAt); err != nil {
			return nil, err
		}
		if client.Secret, err = s.openSecret("RADIUS client:"+client.ID, client.Secret); err != nil {
			return nil, err
		}
		clients = append(clients, client)
	}
	return clients, rows.Err()
}

func (s *Store) CreateRADIUSClient(ctx context.Context, actorID, name, network string, allowPAP, allowAccounting bool, remote string) (domain.RADIUSClient, string, error) {
	name, network = strings.TrimSpace(name), strings.TrimSpace(network)
	if name == "" {
		return domain.RADIUSClient{}, "", fmt.Errorf("client name is required")
	}
	_, parsed, err := net.ParseCIDR(network)
	if err != nil {
		return domain.RADIUSClient{}, "", fmt.Errorf("client network must be a valid CIDR")
	}
	if !allowPAP && !allowAccounting {
		return domain.RADIUSClient{}, "", fmt.Errorf("enable PAP or accounting")
	}
	// Policy and challenge lookups match client names case-insensitively, so "VPN" and "vpn" must not coexist.
	var clash int
	if err = s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM radius_clients WHERE lower(name)=lower($1)`), name).Scan(&clash); err != nil {
		return domain.RADIUSClient{}, "", err
	}
	if clash != 0 {
		return domain.RADIUSClient{}, "", fmt.Errorf("a RADIUS client with that name already exists")
	}
	id, err := randomUUID()
	if err != nil {
		return domain.RADIUSClient{}, "", err
	}
	secret, err := randomToken(32)
	if err != nil {
		return domain.RADIUSClient{}, "", err
	}
	stored, err := s.sealSecret("RADIUS client:"+id, secret)
	if err != nil {
		return domain.RADIUSClient{}, "", err
	}
	canonical := parsed.String()
	_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO radius_clients(id,name,network,shared_secret,allow_pap,allow_accounting) VALUES($1,$2,$3,$4,$5,$6)`), id, name, canonical, stored, allowPAP, allowAccounting)
	if err != nil {
		return domain.RADIUSClient{}, "", err
	}
	client := domain.RADIUSClient{ID: id, Name: name, Network: canonical, AllowPAP: allowPAP, AllowAccounting: allowAccounting, Active: true}
	_ = s.Audit(ctx, actorID, "radius.client_created", remote, map[string]any{"client_id": id, "name": name, "network": canonical})
	return client, secret, nil
}

func (s *Store) SetRADIUSClientActive(ctx context.Context, actorID, clientID string, active bool, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`UPDATE radius_clients SET active=$1 WHERE id=$2`), active, clientID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("RADIUS client not found")
	}
	return s.Audit(ctx, actorID, "radius.client_status_changed", remote, map[string]any{"client_id": clientID, "active": active})
}
