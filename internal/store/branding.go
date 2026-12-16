package store

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"

	"nativesso/internal/domain"
)

var accentPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
var hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

// DefaultBrand is used when no profile matches.
var DefaultBrand = domain.Brand{Name: "NativeSSO", Accent: "#776cff"}

// BrandForHost returns the profile for a custom domain, else the default
// profile, else the built-in brand.
func (s *Store) BrandForHost(ctx context.Context, host string) (domain.Brand, error) {
	for _, h := range []string{strings.ToLower(host), ""} {
		var b domain.Brand
		err := s.db.QueryRowContext(ctx, s.query(`SELECT id,host,product_name,accent_color,tagline,footer FROM brand_profiles WHERE lower(host)=lower($1)`), h).Scan(&b.ID, &b.Host, &b.Name, &b.Accent, &b.Tagline, &b.Footer)
		if err == nil { return b, nil }
		if err != sql.ErrNoRows { return DefaultBrand, err }
	}
	return DefaultBrand, nil
}

func (s *Store) ListBrands(ctx context.Context) ([]domain.Brand, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,host,product_name,accent_color,tagline,footer FROM brand_profiles ORDER BY host`)
	if err != nil { return nil, err }
	defer rows.Close()
	var out []domain.Brand
	for rows.Next() { var b domain.Brand; if err = rows.Scan(&b.ID, &b.Host, &b.Name, &b.Accent, &b.Tagline, &b.Footer); err != nil { return nil, err }; out = append(out, b) }
	return out, rows.Err()
}

// SaveBrand creates or replaces the profile for b.Host. Values are validated
// because they end up in a stylesheet and in HTML.
func (s *Store) SaveBrand(ctx context.Context, actorID string, b domain.Brand, remote string) error {
	b.Host, b.Name, b.Tagline, b.Footer = strings.ToLower(strings.TrimSpace(b.Host)), strings.TrimSpace(b.Name), strings.TrimSpace(b.Tagline), strings.TrimSpace(b.Footer)
	if b.Host != "" && !hostPattern.MatchString(b.Host) { return fmt.Errorf("host must be a domain name such as sso.customer.example (empty for the default profile)") }
	if b.Name == "" || len(b.Name) > 40 { return fmt.Errorf("product name must contain 1 to 40 characters") }
	if b.Accent == "" { b.Accent = "#776cff" }
	if !accentPattern.MatchString(b.Accent) { return fmt.Errorf("accent colour must look like #1a2b3c") }
	if len(b.Tagline) > 200 || len(b.Footer) > 200 { return fmt.Errorf("tagline and footer are limited to 200 characters") }
	id, err := randomUUID()
	if err != nil { return err }
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO brand_profiles(id,host,product_name,accent_color,tagline,footer) VALUES($1,$2,$3,$4,$5,$6)
        ON CONFLICT(host) DO UPDATE SET product_name=excluded.product_name,accent_color=excluded.accent_color,tagline=excluded.tagline,footer=excluded.footer`), id, b.Host, b.Name, b.Accent, b.Tagline, b.Footer); err != nil { return err }
	return s.Audit(ctx, actorID, "brand.saved", remote, map[string]any{"host": b.Host, "name": b.Name})
}

func (s *Store) DeleteBrand(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM brand_profiles WHERE id=$1`), id)
	if err != nil { return err }
	if n, _ := result.RowsAffected(); n != 1 { return fmt.Errorf("profile not found") }
	return s.Audit(ctx, actorID, "brand.deleted", remote, map[string]any{"brand_id": id})
}
