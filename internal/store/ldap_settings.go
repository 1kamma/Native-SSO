package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"nativesso/internal/domain"
)

func (s *Store) LDAPSettings(ctx context.Context, defaults domain.LDAPSettings) (domain.LDAPSettings, error) {
	settings := defaults
	err := s.db.QueryRowContext(ctx, `SELECT listen_address,base_dn,allow_anonymous,tls_cert_file,tls_key_file,search_limit FROM ldap_settings WHERE id=1`).
		Scan(&settings.ListenAddress, &settings.BaseDN, &settings.AllowAnonymous, &settings.TLSCertFile, &settings.TLSKeyFile, &settings.SearchLimit)
	if err == nil { return settings, nil }
	if !errors.Is(err, sql.ErrNoRows) { return domain.LDAPSettings{}, err }
	return defaults, nil
}

func (s *Store) UpdateLDAPSettings(ctx context.Context, actorID string, settings domain.LDAPSettings, remote string) error {
	statement := `INSERT INTO ldap_settings(id,listen_address,base_dn,allow_anonymous,tls_cert_file,tls_key_file,search_limit,updated_at)
        VALUES(1,$1,$2,$3,$4,$5,$6,CURRENT_TIMESTAMP)
        ON CONFLICT(id) DO UPDATE SET listen_address=excluded.listen_address,base_dn=excluded.base_dn,
        allow_anonymous=excluded.allow_anonymous,tls_cert_file=excluded.tls_cert_file,
        tls_key_file=excluded.tls_key_file,search_limit=excluded.search_limit,updated_at=CURRENT_TIMESTAMP`
	if _, err := s.db.ExecContext(ctx, s.query(statement), settings.ListenAddress, settings.BaseDN, settings.AllowAnonymous, settings.TLSCertFile, settings.TLSKeyFile, settings.SearchLimit); err != nil { return fmt.Errorf("save LDAP settings: %w", err) }
	return s.Audit(ctx, actorID, "ldap.settings_updated", remote, map[string]any{
		"listen_address": settings.ListenAddress, "base_dn": settings.BaseDN,
		"allow_anonymous": settings.AllowAnonymous, "tls_enabled": settings.TLSCertFile != "",
		"search_limit": settings.SearchLimit,
	})
}
