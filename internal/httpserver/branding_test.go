package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"nativesso/internal/config"
	"nativesso/internal/domain"
)

func TestBrandingPerHostAndValidation(t *testing.T) {
	clearBrandCache()
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")

	for name, b := range map[string]domain.Brand{
		"bad colour":  {Name: "X", Accent: "red"},
		"css attack":  {Name: "X", Accent: "#000;}body{display:none"},
		"bad host":    {Host: "evil.com/path", Name: "X"},
		"no name":     {Host: "a.example"},
		"long footer": {Name: "X", Footer: strings.Repeat("x", 300)},
	} {
		if err := f.db.SaveBrand(ctx, admin.ID, b, ""); err == nil { t.Errorf("%s accepted", name) }
	}
	if err := f.db.SaveBrand(ctx, admin.ID, domain.Brand{Name: "Acme Identity", Accent: "#ff6600", Tagline: "Welcome to <Acme>"}, ""); err != nil { t.Fatal(err) }
	if err := f.db.SaveBrand(ctx, admin.ID, domain.Brand{Host: "localhost:" + portOf(f.issuer), Name: "Globex Login", Accent: "#00aa55", Footer: "© Globex"}, ""); err != nil { t.Fatal(err) }
	clearBrandCache()

	// 127.0.0.1 (the issuer host) uses the default profile; the custom domain uses its own
	_, page := f.page("/login")
	if !strings.Contains(page, "Acme Identity") || !strings.Contains(page, "Welcome to &lt;Acme&gt;") || strings.Contains(page, "Welcome to <Acme>") { t.Errorf("default brand missing or unescaped:\n%s", page) }
	_, css := f.page("/static/brand.css")
	if !strings.Contains(css, "--accent:#ff6600") { t.Errorf("default css: %s", css) }

	req, _ := http.NewRequest("GET", "http://localhost:"+portOf(f.issuer)+"/login", nil)
	_, custom := f.do(req)
	if !strings.Contains(custom, "Globex Login") || !strings.Contains(custom, "© Globex") || strings.Contains(custom, "Acme Identity") { t.Errorf("custom domain brand:\n%s", custom) }
	req, _ = http.NewRequest("GET", "http://localhost:"+portOf(f.issuer)+"/static/brand.css", nil)
	if _, css = f.do(req); !strings.Contains(css, "#00aa55") { t.Errorf("custom css: %s", css) }

	// replacing a profile updates it rather than duplicating it
	if err := f.db.SaveBrand(ctx, admin.ID, domain.Brand{Host: "localhost:" + portOf(f.issuer), Name: "Globex 2"}, ""); err != nil { t.Fatal(err) }
	list, _ := f.db.ListBrands(ctx)
	if len(list) != 2 { t.Errorf("profiles: %v", list) }
}

func portOf(rawURL string) string { return rawURL[strings.LastIndex(rawURL, ":")+1:] }

type downDB struct{ fakeBackend }

func (downDB) Initialized(context.Context) (bool, error) { return false, context.DeadlineExceeded }

func TestReadinessReflectsDatabaseHealth(t *testing.T) {
	up := New(config.Config{Issuer: "http://127.0.0.1:8080"}, fakeBackend{})
	rec := httptest.NewRecorder()
	up.ServeHTTP(rec, httptest.NewRequest("GET", "/health/ready", nil))
	if rec.Code != http.StatusOK { t.Errorf("healthy: %d", rec.Code) }
	down := New(config.Config{Issuer: "http://127.0.0.1:8080"}, downDB{})
	rec = httptest.NewRecorder()
	down.ServeHTTP(rec, httptest.NewRequest("GET", "/health/ready", nil))
	if rec.Code != http.StatusServiceUnavailable { t.Errorf("database down: %d", rec.Code) }
	rec = httptest.NewRecorder()
	down.ServeHTTP(rec, httptest.NewRequest("GET", "/health/live", nil))
	if rec.Code != http.StatusOK { t.Errorf("liveness must not depend on the database: %d", rec.Code) }
}
