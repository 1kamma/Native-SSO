package httpserver

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"nativesso/internal/brand"
	"nativesso/internal/domain"
)

type brandedWriter struct {
	http.ResponseWriter
	brand domain.Brand
}

func (w brandedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func brandOf(w http.ResponseWriter) domain.Brand {
	if bw, ok := w.(brandedWriter); ok {
		return bw.brand
	}
	return domain.Brand{Name: "NativeSSO", Accent: "#776cff"}
}

type brandCache struct {
	mu      sync.Mutex
	entries map[string]brandEntry
}

type brandEntry struct {
	brand   domain.Brand
	expires time.Time
}

var brands = &brandCache{entries: map[string]brandEntry{}}

func (h *handler) brandFor(ctx context.Context, host string) domain.Brand {
	host = strings.ToLower(host)
	brands.mu.Lock()
	if e, ok := brands.entries[host]; ok && time.Now().Before(e.expires) {
		brands.mu.Unlock()
		return e.brand
	}
	brands.mu.Unlock()
	b, err := h.backend.BrandForHost(ctx, host)
	if err != nil {
		b = domain.Brand{Name: "NativeSSO", Accent: "#776cff"}
	}
	brands.mu.Lock()
	if len(brands.entries) >= 1000 {
		for k, e := range brands.entries {
			if time.Now().After(e.expires) {
				delete(brands.entries, k)
			}
		}
		if len(brands.entries) >= 1000 {
			brands.entries = map[string]brandEntry{}
		}
	}
	brands.entries[host] = brandEntry{b, time.Now().Add(5 * time.Second)}
	brands.mu.Unlock()
	return b
}

func clearBrandCache() {
	brands.mu.Lock()
	brands.entries = map[string]brandEntry{}
	brands.mu.Unlock()
}

// withBrand resolves the profile for the request's host so every page rendered
// for it carries the right name, accent colour and texts.
func (h *handler) withBrand(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(brandedWriter{ResponseWriter: w, brand: h.brandFor(r.Context(), r.Host)}, r)
	})
}

// brandCSS serves the colours and logo for the requesting host. Colours were validated as #rrggbb when saved, so
// they are safe to place in a stylesheet.
func (h *handler) brandCSS(w http.ResponseWriter, r *http.Request) {
	b := brandOf(w)
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=60")
	fmt.Fprint(w, brand.CSS(b))
}

// brandImage answers /brand/logo and /brand/favicon with the image the requesting host's profile chose: an
// uploaded file, a built-in icon, or the product's initial. A favicon with no choice of its own follows the logo.
func (h *handler) brandImage(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { h.writeBrandImage(w, r, brandOf(w), kind) }
}

func (h *handler) writeBrandImage(w http.ResponseWriter, r *http.Request, b domain.Brand, kind string) {
	choice := b.Logo
	if kind == "favicon" {
		if b.Favicon != "" {
			choice = b.Favicon
		} else {
			kind = "logo"
		}
	}
	w.Header().Set("Cache-Control", "private, max-age=300")
	if r.URL.Query().Get("v") != "" {
		w.Header().Set("Cache-Control", "private, max-age=86400")
	}
	// Uploaded images are served as images only: no script can run even if one is opened directly.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	switch {
	case choice == "upload":
		asset, err := h.backend.BrandAsset(r.Context(), b.ID, kind)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", asset.ContentType)
		_, _ = w.Write(asset.Data)
	case strings.HasPrefix(choice, "preset:"):
		svg, ok := brand.IconSVG(strings.TrimPrefix(choice, "preset:"), b.Accent)
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(svg))
	default:
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(brand.InitialSVG(b.Initial(), b.Accent)))
	}
}

// brandIcon renders a built-in icon in a chosen accent colour, for the pickers on the branding page.
func (h *handler) brandIcon(w http.ResponseWriter, r *http.Request) {
	id, ok := trimSuffix(r.PathValue("file"), ".svg")
	accent := r.URL.Query().Get("accent")
	if accent == "" {
		accent = brand.Defaults.Accent
	}
	svg, found := brand.IconSVG(id, accent)
	if !ok || !found {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write([]byte(svg))
}

// brandPreview shows one profile's logo or favicon to administrators.
func (h *handler) brandPreview(w http.ResponseWriter, r *http.Request) {
	if _, allowed, err := h.permission(r, "branding.manage"); err != nil {
		h.internalError(w, err)
		return
	} else if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	kind := r.PathValue("kind")
	if kind != "logo" && kind != "favicon" {
		http.NotFound(w, r)
		return
	}
	b, err := h.backend.BrandByID(r.Context(), r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h.writeBrandImage(w, r, b, kind)
}

func (h *handler) brandingData(r *http.Request, session domain.Session) (page, error) {
	list, err := h.backend.ListBrands(r.Context())
	data := page{Title: "Branding", User: &session.User, CSRF: session.CSRFToken, Brands: list, BrandSchemes: brand.Schemes(), BrandIcons: brand.Icons(), BrandForm: domain.Brand{Accent: brand.Defaults.Accent, Scheme: brand.Defaults.ID, Colors: brand.Defaults.Colors}}
	if id := r.URL.Query().Get("edit"); id != "" && err == nil {
		edit, eerr := h.backend.BrandByID(r.Context(), id)
		if eerr != nil {
			return data, eerr
		}
		if edit.Colors == (domain.BrandColors{}) {
			edit.Colors = brand.Defaults.Colors
		} else {
			edit.Colors = fillColors(edit.Colors)
		}
		if edit.Scheme == "" && edit.Colors == brand.Defaults.Colors && edit.Accent == brand.Defaults.Accent {
			edit.Scheme = brand.Defaults.ID
		} else if edit.Scheme == "" {
			edit.Scheme = "custom"
		}
		data.BrandForm, data.BrandEditing = edit, true
	}
	return data, err
}

func fillColors(c domain.BrandColors) domain.BrandColors {
	d := brand.Defaults.Colors
	pick := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	return domain.BrandColors{Background: pick(c.Background, d.Background), Surface: pick(c.Surface, d.Surface), Text: pick(c.Text, d.Text), BackgroundLight: pick(c.BackgroundLight, d.BackgroundLight), SurfaceLight: pick(c.SurfaceLight, d.SurfaceLight), TextLight: pick(c.TextLight, d.TextLight)}
}

func (h *handler) brandingAdmin(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "branding.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.brandingData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "branding.html", data)
}

func (h *handler) brandingAction(w http.ResponseWriter, r *http.Request, msg string, run func(s domain.Session) error) {
	h.adminAction(w, r, "branding.manage", "branding.html", "/admin/branding", msg, func(s domain.Session) (page, error) { return h.brandingData(r, s) }, func(s domain.Session) error {
		defer clearBrandCache()
		return run(s)
	})
}

// formFile reads an optional uploaded image.
func formFile(r *http.Request, name string) (*domain.BrandAsset, error) {
	file, _, err := r.FormFile(name)
	if err == http.ErrMissingFile {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, brand.MaxImageSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}
	return &domain.BrandAsset{Data: data}, nil
}

func (h *handler) brandingSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2*brand.MaxImageSize+128<<10)
	if err := r.ParseMultipartForm(1 << 20); err != nil && err != http.ErrNotMultipart {
		http.Error(w, fmt.Sprintf("the form or its images are too large (images are limited to %d KB each)", brand.MaxImageSize>>10), http.StatusRequestEntityTooLarge)
		return
	}
	h.brandingAction(w, r, "Branding saved", func(s domain.Session) error {
		b := domain.Brand{Host: r.FormValue("host"), Name: r.FormValue("name"), Accent: r.FormValue("accent"), Tagline: r.FormValue("tagline"), Footer: r.FormValue("footer"),
			Scheme: r.FormValue("scheme"), Logo: r.FormValue("logo"), Favicon: r.FormValue("favicon"),
			Colors: domain.BrandColors{Background: r.FormValue("bg"), Surface: r.FormValue("surface"), Text: r.FormValue("text"), BackgroundLight: r.FormValue("bg_light"), SurfaceLight: r.FormValue("surface_light"), TextLight: r.FormValue("text_light")}}
		// A preset replaces the colour fields; the built-in scheme needs no stored colours at all.
		if preset, ok := brand.FindScheme(b.Scheme); ok {
			b.Accent, b.Colors = preset.Accent, preset.Colors
			if preset.ID == brand.Defaults.ID {
				b.Colors = domain.BrandColors{}
			}
		}
		var err error
		if b.LogoFile, err = formFile(r, "logo_file"); err != nil {
			return err
		}
		if b.FaviconFile, err = formFile(r, "favicon_file"); err != nil {
			return err
		}
		return h.backend.SaveBrand(r.Context(), s.User.ID, b, r.RemoteAddr)
	})
}

func (h *handler) brandingDelete(w http.ResponseWriter, r *http.Request) {
	h.brandingAction(w, r, "Branding deleted", func(s domain.Session) error {
		return h.backend.DeleteBrand(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
	})
}
