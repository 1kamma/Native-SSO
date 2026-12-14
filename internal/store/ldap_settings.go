package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"nativesso/internal/domain"
)

func (s *Store) LDAPSettings(ctx context.Context, defaults domain.LDAPSettings) (domain.LDAPSettings, error) {
	settings := defaults
	err := s.db.QueryRowContext(ctx, `SELECT listen_address,base_dn,allow_anonymous,tls_cert_file,tls_key_file,search_limit FROM ldap_settings WHERE id=1`).
		Scan(&settings.ListenAddress, &settings.BaseDN, &settings.AllowAnonymous, &settings.TLSCertFile, &settings.TLSKeyFile, &settings.SearchLimit)
	if err == nil {
		modeErr := s.db.QueryRowContext(ctx, `SELECT tls_mode FROM ldap_transport_settings WHERE id=1`).Scan(&settings.TLSMode)
		if errors.Is(modeErr, sql.ErrNoRows) { if settings.TLSCertFile == "" { settings.TLSMode = "plain" } else { settings.TLSMode = "ldaps" } } else if modeErr != nil { return domain.LDAPSettings{}, modeErr }
		settings.Compat = "standard"
		if compatErr := s.db.QueryRowContext(ctx, `SELECT mode FROM ldap_compat_settings WHERE id=1`).Scan(&settings.Compat); compatErr != nil && !errors.Is(compatErr, sql.ErrNoRows) { return domain.LDAPSettings{}, compatErr }
		return settings, nil
	}
	if !errors.Is(err, sql.ErrNoRows) { return domain.LDAPSettings{}, err }
	return defaults, nil
}

func (s *Store) UpdateLDAPSettings(ctx context.Context, actorID string, settings domain.LDAPSettings, remote string) error {
	settings.TLSMode = strings.ToLower(strings.TrimSpace(settings.TLSMode)); if settings.TLSMode == "" { if settings.TLSCertFile == "" { settings.TLSMode = "plain" } else { settings.TLSMode = "ldaps" } }
	tx, err := s.db.BeginTx(ctx, nil); if err != nil { return err }; defer tx.Rollback()
	statement := `INSERT INTO ldap_settings(id,listen_address,base_dn,allow_anonymous,tls_cert_file,tls_key_file,search_limit,updated_at)
        VALUES(1,$1,$2,$3,$4,$5,$6,CURRENT_TIMESTAMP)
        ON CONFLICT(id) DO UPDATE SET listen_address=excluded.listen_address,base_dn=excluded.base_dn,
        allow_anonymous=excluded.allow_anonymous,tls_cert_file=excluded.tls_cert_file,
        tls_key_file=excluded.tls_key_file,search_limit=excluded.search_limit,updated_at=CURRENT_TIMESTAMP`
	if _, err = tx.ExecContext(ctx, s.query(statement), settings.ListenAddress, settings.BaseDN, settings.AllowAnonymous, settings.TLSCertFile, settings.TLSKeyFile, settings.SearchLimit); err != nil { return fmt.Errorf("save LDAP settings: %w", err) }
	transport := `INSERT INTO ldap_transport_settings(id,tls_mode,updated_at) VALUES(1,$1,CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET tls_mode=excluded.tls_mode,updated_at=CURRENT_TIMESTAMP`
	if _, err = tx.ExecContext(ctx, s.query(transport), settings.TLSMode); err != nil { return fmt.Errorf("save LDAP transport settings: %w", err) }
	if settings.Compat == "" { settings.Compat = "standard" }
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO ldap_compat_settings(id,mode) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET mode=excluded.mode`), settings.Compat); err != nil { return fmt.Errorf("save LDAP compatibility mode: %w", err) }
	if err = tx.Commit(); err != nil { return err }
	return s.Audit(ctx, actorID, "ldap.settings_updated", remote, map[string]any{
		"listen_address": settings.ListenAddress, "base_dn": settings.BaseDN,
		"allow_anonymous": settings.AllowAnonymous, "tls_mode": settings.TLSMode,
		"search_limit": settings.SearchLimit, "compat": settings.Compat,
	})
}
