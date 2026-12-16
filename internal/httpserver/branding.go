package httpserver

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"nativesso/internal/domain"
)

type brandedWriter struct {
	http.ResponseWriter
	brand domain.Brand
}

func (w brandedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func brandOf(w http.ResponseWriter) domain.Brand {
	if bw, ok := w.(brandedWriter); ok { return bw.brand }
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
	if e, ok := brands.entries[host]; ok && time.Now().Before(e.expires) { brands.mu.Unlock(); return e.brand }
	brands.mu.Unlock()
	b, err := h.backend.BrandForHost(ctx, host)
	if err != nil { b = domain.Brand{Name: "NativeSSO", Accent: "#776cff"} }
	brands.mu.Lock()
	brands.entries[host] = brandEntry{b, time.Now().Add(5 * time.Second)}
	brands.mu.Unlock()
	return b
}

func clearBrandCache() { brands.mu.Lock(); brands.entries = map[string]brandEntry{}; brands.mu.Unlock() }

// withBrand resolves the profile for the request's host so every page rendered
// for it carries the right name, accent colour and texts.
func (h *handler) withBrand(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(brandedWriter{ResponseWriter: w, brand: h.brandFor(r.Context(), r.Host)}, r)
	})
}

// brandCSS serves the accent colour for the requesting host. The colour was
// validated as #rrggbb when saved, so it is safe to place in a stylesheet.
func (h *handler) brandCSS(w http.ResponseWriter, r *http.Request) {
	b := brandOf(w)
	accent := b.Accent
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=60")
	fmt.Fprintf(w, ":root{--accent:%s}.brand,.logo span{background:linear-gradient(135deg,%s,%s)}\n", accent, accent, accent)
}

func (h *handler) brandingData(r *http.Request, session domain.Session) (page, error) {
	list, err := h.backend.ListBrands(r.Context())
	return page{Title: "Branding", User: &session.User, CSRF: session.CSRFToken, Brands: list}, err
}

func (h *handler) brandingAdmin(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "branding.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	data, err := h.brandingData(r, session)
	if err != nil { h.internalError(w, err); return }
	h.render(w, "branding.html", data)
}

func (h *handler) brandingAction(w http.ResponseWriter, r *http.Request, msg string, run func(s domain.Session) error) {
	h.adminAction(w, r, "branding.manage", "branding.html", "/admin/branding", msg, func(s domain.Session) (page, error) { return h.brandingData(r, s) }, func(s domain.Session) error {
		defer clearBrandCache()
		return run(s)
	})
}

func (h *handler) brandingSave(w http.ResponseWriter, r *http.Request) {
	h.brandingAction(w, r, "Branding saved", func(s domain.Session) error {
		return h.backend.SaveBrand(r.Context(), s.User.ID, domain.Brand{Host: r.FormValue("host"), Name: r.FormValue("name"), Accent: r.FormValue("accent"), Tagline: r.FormValue("tagline"), Footer: r.FormValue("footer")}, r.RemoteAddr)
	})
}

func (h *handler) brandingDelete(w http.ResponseWriter, r *http.Request) {
	h.brandingAction(w, r, "Branding deleted", func(s domain.Session) error { return h.backend.DeleteBrand(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr) })
}
