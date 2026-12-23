package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"nativesso/internal/brand"
	"nativesso/internal/domain"
)

var accentPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
var hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)

// DefaultBrand is used when no profile matches.
var DefaultBrand = domain.Brand{Name: "NativeSSO", Accent: "#776cff"}

const brandColumns = `id,host,product_name,accent_color,tagline,footer`

func scanBrand(row interface{ Scan(...any) error }) (domain.Brand, error) {
	var b domain.Brand
	err := row.Scan(&b.ID, &b.Host, &b.Name, &b.Accent, &b.Tagline, &b.Footer)
	return b, err
}

// brandSettings is what is kept next to a profile: the colour scheme, the logo and favicon choice.
type brandSettings struct{ scheme, colors, logo, favicon, version string }

func (s *Store) loadBrandSettings(ctx context.Context, b *domain.Brand) error {
	var st brandSettings
	err := s.db.QueryRowContext(ctx, s.query(`SELECT scheme,colors,logo,favicon,version FROM brand_settings WHERE brand_id=$1`), b.ID).Scan(&st.scheme, &st.colors, &st.logo, &st.favicon, &st.version)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	b.Scheme, b.Logo, b.Favicon, b.Version = st.scheme, st.logo, st.favicon, st.version
	if st.colors != "" {
		_ = json.Unmarshal([]byte(st.colors), &b.Colors)
	}
	return nil
}

// BrandForHost returns the profile for a custom domain, else the default
// profile, else the built-in brand.
func (s *Store) BrandForHost(ctx context.Context, host string) (domain.Brand, error) {
	for _, h := range []string{strings.ToLower(host), ""} {
		b, err := scanBrand(s.db.QueryRowContext(ctx, s.query(`SELECT `+brandColumns+` FROM brand_profiles WHERE lower(host)=lower($1)`), h))
		if err == nil {
			return b, s.loadBrandSettings(ctx, &b)
		}
		if err != sql.ErrNoRows {
			return DefaultBrand, err
		}
	}
	return DefaultBrand, nil
}

func (s *Store) ListBrands(ctx context.Context) ([]domain.Brand, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+brandColumns+` FROM brand_profiles ORDER BY host`)
	if err != nil {
		return nil, err
	}
	var out []domain.Brand
	for rows.Next() {
		b, err := scanBrand(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, b)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range out {
		if err = s.loadBrandSettings(ctx, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// BrandByID returns one profile for editing.
func (s *Store) BrandByID(ctx context.Context, id string) (domain.Brand, error) {
	b, err := scanBrand(s.db.QueryRowContext(ctx, s.query(`SELECT `+brandColumns+` FROM brand_profiles WHERE id=$1`), id))
	if err == sql.ErrNoRows {
		return b, fmt.Errorf("profile not found")
	}
	if err != nil {
		return b, err
	}
	return b, s.loadBrandSettings(ctx, &b)
}

// BrandAsset returns an uploaded logo or favicon ("logo" or "favicon") of a profile.
func (s *Store) BrandAsset(ctx context.Context, brandID, kind string) (domain.BrandAsset, error) {
	var a domain.BrandAsset
	err := s.db.QueryRowContext(ctx, s.query(`SELECT content_type,data FROM brand_assets WHERE brand_id=$1 AND kind=$2`), brandID, kind).Scan(&a.ContentType, &a.Data)
	if err == sql.ErrNoRows {
		return a, fmt.Errorf("no uploaded %s", kind)
	}
	return a, err
}

func validImageChoice(value string) error {
	switch {
	case value == "" || value == "upload":
		return nil
	case strings.HasPrefix(value, "preset:"):
		if _, ok := brand.FindIcon(strings.TrimPrefix(value, "preset:")); ok {
			return nil
		}
	}
	return fmt.Errorf("unknown logo choice %q", value)
}

func validColors(c domain.BrandColors) error {
	for name, v := range map[string]string{"background": c.Background, "surface": c.Surface, "text": c.Text, "light background": c.BackgroundLight, "light surface": c.SurfaceLight, "light text": c.TextLight} {
		if v != "" && !accentPattern.MatchString(v) {
			return fmt.Errorf("the %s colour must look like #1a2b3c", name)
		}
	}
	return nil
}

// SaveBrand creates or replaces the profile for b.Host. Values are validated
// because they end up in a stylesheet and in HTML.
func (s *Store) SaveBrand(ctx context.Context, actorID string, b domain.Brand, remote string) error {
	b.Host, b.Name, b.Tagline, b.Footer = strings.ToLower(strings.TrimSpace(b.Host)), strings.TrimSpace(b.Name), strings.TrimSpace(b.Tagline), strings.TrimSpace(b.Footer)
	if b.Host != "" && !hostPattern.MatchString(b.Host) {
		return fmt.Errorf("host must be a domain name such as sso.customer.example (empty for the default profile)")
	}
	if b.Name == "" || len(b.Name) > 40 {
		return fmt.Errorf("product name must contain 1 to 40 characters")
	}
	if b.Accent == "" {
		b.Accent = "#776cff"
	}
	if !accentPattern.MatchString(b.Accent) {
		return fmt.Errorf("accent colour must look like #1a2b3c")
	}
	if len(b.Tagline) > 200 || len(b.Footer) > 200 {
		return fmt.Errorf("tagline and footer are limited to 200 characters")
	}
	if err := validColors(b.Colors); err != nil {
		return err
	}
	if b.Scheme != "" && b.Scheme != "custom" {
		if _, ok := brand.FindScheme(b.Scheme); !ok {
			return fmt.Errorf("unknown colour scheme %q", b.Scheme)
		}
	}
	for _, v := range []string{b.Logo, b.Favicon} {
		if err := validImageChoice(v); err != nil {
			return err
		}
	}
	files := map[string]*domain.BrandAsset{"logo": b.LogoFile, "favicon": b.FaviconFile}
	for kind, f := range files {
		if f == nil {
			continue
		}
		ct, err := brand.SniffImage(f.Data)
		if err != nil {
			return fmt.Errorf("%s: %w", kind, err)
		}
		f.ContentType = ct
	}
	if b.LogoFile != nil {
		b.Logo = "upload"
	}
	if b.FaviconFile != nil {
		b.Favicon = "upload"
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
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO brand_profiles(id,host,product_name,accent_color,tagline,footer) VALUES($1,$2,$3,$4,$5,$6)
        ON CONFLICT(host) DO UPDATE SET product_name=excluded.product_name,accent_color=excluded.accent_color,tagline=excluded.tagline,footer=excluded.footer`), id, b.Host, b.Name, b.Accent, b.Tagline, b.Footer); err != nil {
		return err
	}
	if err = tx.QueryRowContext(ctx, s.query(`SELECT id FROM brand_profiles WHERE lower(host)=lower($1)`), b.Host).Scan(&id); err != nil {
		return err
	}
	for kind, choice := range map[string]string{"logo": b.Logo, "favicon": b.Favicon} {
		if f := files[kind]; f != nil {
			if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO brand_assets(brand_id,kind,content_type,data) VALUES($1,$2,$3,$4) ON CONFLICT(brand_id,kind) DO UPDATE SET content_type=excluded.content_type,data=excluded.data`), id, kind, f.ContentType, f.Data); err != nil {
				return err
			}
			continue
		}
		if choice == "upload" {
			var n int
			if err = tx.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM brand_assets WHERE brand_id=$1 AND kind=$2`), id, kind).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return fmt.Errorf("%s: choose an image file to upload", kind)
			}
			continue
		}
		if _, err = tx.ExecContext(ctx, s.query(`DELETE FROM brand_assets WHERE brand_id=$1 AND kind=$2`), id, kind); err != nil {
			return err
		}
	}
	colors := ""
	if b.Colors != (domain.BrandColors{}) {
		data, _ := json.Marshal(b.Colors)
		colors = string(data)
	}
	if b.Scheme == "custom" {
		b.Scheme = ""
	}
	if _, err = tx.ExecContext(ctx, s.query(`INSERT INTO brand_settings(brand_id,scheme,colors,logo,favicon,version) VALUES($1,$2,$3,$4,$5,$6)
        ON CONFLICT(brand_id) DO UPDATE SET scheme=excluded.scheme,colors=excluded.colors,logo=excluded.logo,favicon=excluded.favicon,version=excluded.version`), id, b.Scheme, colors, b.Logo, b.Favicon, strconv.FormatInt(time.Now().UnixNano(), 10)); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.Audit(ctx, actorID, "brand.saved", remote, map[string]any{"host": b.Host, "name": b.Name, "scheme": b.Scheme, "logo": b.Logo, "favicon": b.Favicon})
}

func (s *Store) DeleteBrand(ctx context.Context, actorID, id, remote string) error {
	result, err := s.db.ExecContext(ctx, s.query(`DELETE FROM brand_profiles WHERE id=$1`), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return fmt.Errorf("profile not found")
	}
	return s.Audit(ctx, actorID, "brand.deleted", remote, map[string]any{"brand_id": id})
}
