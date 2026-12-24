package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/pgp"
	"nativesso/internal/safehttp"
)

// ErrGPGNotFound reports that no key matches.
var ErrGPGNotFound = errors.New("key not found")

const gpgKeyColumns = `fingerprint,key_id,algo,bits,uids,created_at,expires_at,revoked,subkey_count,sig_count,armor,source,added_by,added_at`

// GPGSettings returns the key server settings; a server that never saved them has the server off.
func (s *Store) GPGSettings(ctx context.Context) (domain.GPGSettings, error) {
	out := domain.GPGSettings{UploadPolicy: "off"}
	err := s.db.QueryRowContext(ctx, `SELECT enabled,upload_policy FROM gpg_settings WHERE id=1`).Scan(&out.Enabled, &out.UploadPolicy)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	return out, err
}

func (s *Store) SetGPGSettings(ctx context.Context, actorID string, in domain.GPGSettings, remote string) error {
	switch in.UploadPolicy {
	case "off", "anyone":
	default:
		return fmt.Errorf("upload policy must be off or anyone")
	}
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO gpg_settings(id,enabled,upload_policy) VALUES(1,$1,$2) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,upload_policy=excluded.upload_policy`), in.Enabled, in.UploadPolicy); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "gpg.settings_changed", remote, map[string]any{"enabled": in.Enabled, "upload_policy": in.UploadPolicy})
}

func scanGPGKey(row interface{ Scan(...any) error }) (domain.GPGKey, error) {
	var k domain.GPGKey
	var uids string
	var expires sql.NullTime
	if err := row.Scan(&k.Fingerprint, &k.KeyID, &k.Algo, &k.Bits, &uids, &k.Created, &expires, &k.Revoked, &k.SubkeyCount, &k.SigCount, &k.Armor, &k.Source, &k.AddedBy, &k.AddedAt); err != nil {
		return k, err
	}
	if uids != "" {
		k.UIDs = strings.Split(uids, "\n")
	}
	if expires.Valid {
		t := expires.Time.UTC()
		k.Expires = &t
	}
	return k, nil
}

func likeEscape(v string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(v)
}

// SearchGPGKeys finds keys the way HKP clients ask: by "0x" fingerprint or key id, or by a fragment of an
// identity (name or email). An empty search lists everything, up to limit keys.
func (s *Store) SearchGPGKeys(ctx context.Context, search string, limit int) ([]domain.GPGKey, error) {
	search = strings.TrimSpace(search)
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	where, arg := "1=1", ""
	if search != "" {
		hex := strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(search, "0x"), "0X"))
		if isHex(hex) && (len(hex) == 8 || len(hex) == 16 || len(hex) == 40 || len(hex) == 64) {
			switch len(hex) {
			case 8:
				where, arg = `key_id LIKE $1 ESCAPE '\'`, "%"+hex
			case 16:
				where, arg = `key_id=$1`, hex
			default:
				where, arg = `fingerprint=$1`, hex
			}
		} else {
			where, arg = `lower(uids) LIKE $1 ESCAPE '\'`, "%"+likeEscape(strings.ToLower(search))+"%"
		}
	}
	args := []any{}
	if arg != "" {
		args = append(args, arg)
	}
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT `+gpgKeyColumns+` FROM gpg_keys WHERE `+where+` ORDER BY added_at DESC, fingerprint LIMIT `+fmt.Sprint(limit)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.GPGKey
	for rows.Next() {
		k, err := scanGPGKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func isHex(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

func (s *Store) GPGKey(ctx context.Context, fingerprint string) (domain.GPGKey, error) {
	k, err := scanGPGKey(s.db.QueryRowContext(ctx, s.query(`SELECT `+gpgKeyColumns+` FROM gpg_keys WHERE fingerprint=$1`), strings.ToUpper(fingerprint)))
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrGPGNotFound
	}
	return k, err
}

// ImportGPGKeys stores the public keys in armored. Keys that are already held are only replaced by a copy that
// cannot be a stripped-down version of the stored one (it must have at least as many identities, subkeys and
// signatures) or that revokes the key; a revoked key never reverts to a live one. It returns the keys that changed.
func (s *Store) ImportGPGKeys(ctx context.Context, actorID, armored, source, remote string) ([]domain.GPGKey, error) {
	infos, err := pgp.Parse(armored)
	if err != nil {
		return nil, err
	}
	if source == "uploaded" && len(infos) > 5 {
		return nil, fmt.Errorf("upload at most five keys at once")
	}
	var changed []domain.GPGKey
	for _, info := range infos {
		if len(info.UIDs) == 0 && !info.Revoked {
			return nil, fmt.Errorf("key %s has no identity with a valid self-signature", info.Fingerprint)
		}
		old, err := s.GPGKey(ctx, info.Fingerprint)
		exists := err == nil
		if err != nil && !errors.Is(err, ErrGPGNotFound) {
			return nil, err
		}
		if exists {
			// A public upload may only update a key that was itself uploaded. A key an administrator imported or
			// fetched from a trusted upstream is not replaced by whoever sends a "richer" copy of it.
			if source == "uploaded" && old.Source != "uploaded" {
				continue
			}
			richer := len(info.UIDs) >= len(old.UIDs) && info.Subkeys >= old.SubkeyCount && info.Signatures >= old.SigCount
			if old.Revoked && !info.Revoked {
				continue
			}
			if !(richer || (info.Revoked && !old.Revoked)) {
				continue
			}
			if info.Armor == old.Armor {
				continue
			}
		}
		var expires any
		if info.Expires != nil {
			expires = info.Expires.UTC()
		}
		_, err = s.db.ExecContext(ctx, s.query(`INSERT INTO gpg_keys(fingerprint,key_id,algo,bits,uids,created_at,expires_at,revoked,subkey_count,sig_count,armor,source,added_by,added_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
            ON CONFLICT(fingerprint) DO UPDATE SET algo=excluded.algo,bits=excluded.bits,uids=excluded.uids,expires_at=excluded.expires_at,revoked=excluded.revoked,subkey_count=excluded.subkey_count,sig_count=excluded.sig_count,armor=excluded.armor`),
			info.Fingerprint, info.KeyID, info.Algo, info.Bits, strings.Join(info.UIDs, "\n"), info.Created.UTC(), expires, info.Revoked, info.Subkeys, info.Signatures, info.Armor, source, actorID, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		if err = s.Audit(ctx, actorID, "gpg.key_imported", remote, map[string]any{"fingerprint": info.Fingerprint, "source": source, "revoked": info.Revoked, "updated": exists}); err != nil {
			return nil, err
		}
		k, err := s.GPGKey(ctx, info.Fingerprint)
		if err != nil {
			return nil, err
		}
		changed = append(changed, k)
	}
	return changed, nil
}

func (s *Store) DeleteGPGKey(ctx context.Context, actorID, fingerprint, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM gpg_keys WHERE fingerprint=$1`), strings.ToUpper(fingerprint))
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrGPGNotFound
	}
	return s.Audit(ctx, actorID, "gpg.key_deleted", remote, map[string]any{"fingerprint": strings.ToUpper(fingerprint)})
}

// ---- other key servers ----

// NormalizeGPGUpstreamURL turns hkps://host and hkp://host into https/http URLs and requires a safe target.
func NormalizeGPGUpstreamURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(raw, "hkps://"):
		raw = "https://" + strings.TrimPrefix(raw, "hkps://")
	case strings.HasPrefix(raw, "hkp://"):
		raw = "http://" + strings.TrimPrefix(raw, "hkp://")
	}
	raw = strings.TrimRight(raw, "/")
	if err := safehttp.CheckURL(raw); err != nil {
		return "", err
	}
	if u, _ := url.Parse(raw); u.RawQuery != "" {
		return "", fmt.Errorf("the key server address must not contain a query")
	}
	return raw, nil
}

func (s *Store) ListGPGUpstreams(ctx context.Context) ([]domain.GPGUpstream, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,position,match_pattern,url,mode FROM gpg_upstreams ORDER BY position,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.GPGUpstream
	for rows.Next() {
		var u domain.GPGUpstream
		if err = rows.Scan(&u.ID, &u.Position, &u.Match, &u.URL, &u.Mode); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) AddGPGUpstream(ctx context.Context, actorID string, u domain.GPGUpstream, remote string) error {
	var err error
	if u.URL, err = NormalizeGPGUpstreamURL(u.URL); err != nil {
		return err
	}
	u.Match = strings.ToLower(strings.TrimSpace(u.Match))
	if u.Match == "" {
		u.Match = "*"
	}
	u.Match = strings.TrimPrefix(u.Match, "@")
	if u.Match != "*" && (strings.ContainsAny(u.Match, " /@*") || !strings.Contains(u.Match, ".")) {
		return fmt.Errorf("match must be * or an email domain such as example.org")
	}
	if u.Mode != "proxy" && u.Mode != "redirect" {
		return fmt.Errorf("mode must be proxy or redirect")
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	var next int
	_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(position),0)+1 FROM gpg_upstreams`).Scan(&next)
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO gpg_upstreams(id,position,match_pattern,url,mode) VALUES($1,$2,$3,$4,$5)`), id, next, u.Match, u.URL, u.Mode); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "gpg.upstream_added", remote, map[string]any{"match": u.Match, "url": u.URL, "mode": u.Mode})
}

func (s *Store) DeleteGPGUpstream(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM gpg_upstreams WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("key server rule not found")
	}
	return s.Audit(ctx, actorID, "gpg.upstream_deleted", remote, map[string]any{"id": id})
}

// RecordGPGGenerated audits that a key pair was generated for an administrator. Only the public fingerprint is
// recorded: the private key is never stored.
func (s *Store) RecordGPGGenerated(ctx context.Context, actorID, fingerprint, algorithm, remote string) error {
	return s.Audit(ctx, actorID, "gpg.key_generated", remote, map[string]any{"fingerprint": fingerprint, "algorithm": algorithm})
}

// RecordGPGLDAP audits an LDAP schema installation or key publication (what is "schema_installed" or "published").
// The directory credentials are not recorded.
func (s *Store) RecordGPGLDAP(ctx context.Context, actorID, what, directory string, keys int, remote string) error {
	return s.Audit(ctx, actorID, "gpg.ldap_"+what, remote, map[string]any{"directory": directory, "keys": keys})
}
