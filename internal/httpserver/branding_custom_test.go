package httpserver

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"nativesso/internal/brand"
	"nativesso/internal/domain"
)

// postBranding submits the branding form as a browser does, with optional file uploads.
func (f *oidcFixture) postBranding(fields url.Values, files map[string][]byte) (*http.Response, string) {
	f.t.Helper()
	_, pg := f.page("/admin")
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("csrf", f.hidden(pg, "csrf"))
	for k, vs := range fields {
		for _, v := range vs {
			mw.WriteField(k, v)
		}
	}
	for name, data := range files {
		part, _ := mw.CreateFormFile(name, "upload.bin")
		part.Write(data)
	}
	mw.Close()
	req, _ := http.NewRequest("POST", f.issuer+"/admin/branding", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return f.do(req)
}

var tinyPNG = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\xff\xff?\x00\x05\xfe\x02\xfe\xa7\x9a\xa0\xa0\x00\x00\x00\x00IEND\xaeB`\x82")

func TestBrandingColourSchemesLogosAndFavicons(t *testing.T) {
	clearBrandCache()
	f := newOIDCFixture(t)
	f.login()

	// the login page links a favicon even before anything is customized, and it is generated from the name
	resp, page := f.page("/login")
	if !strings.Contains(page, `rel="icon" href="/brand/favicon`) {
		t.Errorf("no favicon link:\n%s", page)
	}
	resp, svg := f.page("/brand/favicon")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/svg+xml" || !strings.Contains(svg, "#776cff") || !strings.Contains(svg, ">N</text>") {
		t.Errorf("default favicon: %d %s", resp.StatusCode, svg)
	}
	if resp, _ = f.page("/favicon.ico"); resp.StatusCode != http.StatusOK {
		t.Errorf("/favicon.ico: %d", resp.StatusCode)
	}

	// a preset scheme and a built-in logo, with the favicon following the logo
	if resp, body := f.postBranding(url.Values{"name": {"Acme Identity"}, "scheme": {"ocean"}, "logo": {"preset:shield"}, "favicon": {""}}, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d %s", resp.StatusCode, body)
	}
	clearBrandCache()
	ocean, _ := brand.FindScheme("ocean")
	_, css := f.page("/static/brand.css")
	for _, want := range []string{"--accent:" + ocean.Accent, "--panel:" + ocean.Colors.Surface, ocean.Colors.Background, `html[data-theme="light"] body{background:` + ocean.Colors.BackgroundLight, ".logo span{background:url(/brand/logo?v="} {
		if !strings.Contains(css, want) {
			t.Errorf("css lacks %q:\n%s", want, css)
		}
	}
	resp, svg = f.page("/brand/logo")
	if resp.StatusCode != http.StatusOK || !strings.Contains(svg, ocean.Accent) || !strings.Contains(svg, "<path") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("preset logo: %d %s", resp.StatusCode, svg)
	}
	if _, fav := f.page("/brand/favicon"); fav != svg {
		t.Error("a favicon with no choice of its own must follow the logo")
	}
	_, page = f.page("/login")
	if !strings.Contains(page, `/brand/favicon?v=`) || !strings.Contains(page, "Acme Identity") {
		t.Errorf("login page:\n%s", page)
	}

	// a separate favicon preset
	f.postBranding(url.Values{"name": {"Acme Identity"}, "scheme": {"ocean"}, "logo": {"preset:shield"}, "favicon": {"preset:bolt"}}, nil)
	clearBrandCache()
	if _, fav := f.page("/brand/favicon"); fav == svg || !strings.Contains(fav, "M36 10 18 36") {
		t.Errorf("favicon preset: %s", fav)
	}

	// hand-picked colours
	f.postBranding(url.Values{"name": {"Acme"}, "scheme": {"custom"}, "accent": {"#112233"}, "bg": {"#010203"}, "surface": {"#0a0b0c"}, "text": {"#ffeedd"}}, nil)
	clearBrandCache()
	_, css = f.page("/static/brand.css")
	if !strings.Contains(css, "--accent:#112233") || !strings.Contains(css, "#010203") || !strings.Contains(css, "#ffeedd") || strings.Contains(css, ".logo span{background:url") {
		t.Errorf("custom css:\n%s", css)
	}
	if strings.Contains(css, `html[data-theme="light"] body`) {
		t.Error("light theme overridden although no light colour was given")
	}

	// uploads: stored, served with the sniffed type, and harmless
	if resp, body := f.postBranding(url.Values{"name": {"Acme"}, "scheme": {"custom"}, "accent": {"#112233"}}, map[string][]byte{"logo_file": tinyPNG, "favicon_file": []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>`)}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("upload: %d %s", resp.StatusCode, body)
	}
	clearBrandCache()
	resp, got := f.page("/brand/logo")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/png" || got != string(tinyPNG) {
		t.Errorf("uploaded logo: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if resp, _ = f.page("/brand/favicon"); resp.Header.Get("Content-Type") != "image/svg+xml" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("uploaded favicon headers: %v", resp.Header)
	}
	// saving again without a file keeps the upload; choosing a preset drops it
	f.postBranding(url.Values{"name": {"Acme"}, "scheme": {"custom"}, "accent": {"#112233"}, "logo": {"upload"}, "favicon": {"upload"}}, nil)
	clearBrandCache()
	if resp, _ = f.page("/brand/logo"); resp.Header.Get("Content-Type") != "image/png" {
		t.Error("the stored upload was lost on re-save")
	}
	f.postBranding(url.Values{"name": {"Acme"}, "scheme": {"custom"}, "accent": {"#112233"}, "logo": {"preset:key"}}, nil)
	clearBrandCache()
	if resp, _ = f.page("/brand/logo"); resp.Header.Get("Content-Type") != "image/svg+xml" {
		t.Error("preset after upload")
	}
	ctx := context.Background()
	var n int
	list, _ := f.db.ListBrands(ctx)
	if _, err := f.db.BrandAsset(ctx, list[0].ID, "logo"); err == nil {
		t.Error("the old upload was kept after switching to a preset")
		_ = n
	}

	// the admin editor round-trips a profile; previews are for administrators only
	_, edit := f.page("/admin/branding?edit=" + list[0].ID)
	if !strings.Contains(edit, `value="#112233"`) || !strings.Contains(edit, `value="preset:key" checked`) {
		t.Errorf("edit form not prefilled:\n%s", edit)
	}
	if resp, _ = f.page("/admin/branding/preview/" + list[0].ID + "/logo"); resp.StatusCode != http.StatusOK {
		t.Errorf("preview: %d", resp.StatusCode)
	}
	if resp, _ = f.page("/brand/icon/shield.svg?accent=%23ff0000"); resp.StatusCode != http.StatusOK {
		t.Errorf("icon: %d", resp.StatusCode)
	}
	if resp, _ = f.page("/brand/icon/shield.svg?accent=red%3B%7Dbody%7Bx"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a non-colour accent was rendered: %d", resp.StatusCode)
	}
	if resp, _ = f.page("/brand/icon/nope.svg"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown icon: %d", resp.StatusCode)
	}
}

func TestBrandingRejectsUnsafeInput(t *testing.T) {
	clearBrandCache()
	f := newOIDCFixture(t)
	f.login()
	ok := url.Values{"name": {"X"}, "scheme": {"custom"}, "accent": {"#112233"}}
	with := func(k, v string) url.Values {
		c := url.Values{}
		for a, b := range ok {
			c[a] = b
		}
		c.Set(k, v)
		return c
	}
	for name, c := range map[string]struct {
		fields url.Values
		files  map[string][]byte
	}{
		"css in a colour":     {with("bg", "#000;}body{display:none"), nil},
		"bad light colour":    {with("text_light", "red"), nil},
		"unknown scheme":      {with("scheme", "neon"), nil},
		"unknown icon":        {with("logo", "preset:../../etc"), nil},
		"upload without file": {with("logo", "upload"), nil},
		"script in svg":       {ok, map[string][]byte{"logo_file": []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)}},
		"event handler svg":   {ok, map[string][]byte{"favicon_file": []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`)}},
		"html as image":       {ok, map[string][]byte{"logo_file": []byte(`<html><script>alert(1)</script></html>`)}},
		"oversized image":     {ok, map[string][]byte{"logo_file": append(append([]byte{}, tinyPNG...), make([]byte, brand.MaxImageSize)...)}},
	} {
		resp, _ := f.postBranding(c.fields, c.files)
		if resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusOK {
			t.Errorf("%s accepted (%d)", name, resp.StatusCode)
		}
	}
	list, _ := f.db.ListBrands(context.Background())
	if len(list) != 0 {
		t.Errorf("a rejected request left a profile behind: %+v", list)
	}
	if _, err := f.db.BrandAsset(context.Background(), "x", "logo"); err == nil {
		t.Error("asset for unknown profile")
	}
	_ = domain.Brand{}
}

func TestBrandPackage(t *testing.T) {
	for _, s := range brand.Schemes() {
		for _, c := range []string{s.Accent, s.Colors.Background, s.Colors.Surface, s.Colors.Text, s.Colors.BackgroundLight, s.Colors.SurfaceLight, s.Colors.TextLight} {
			if !brand.ValidColor(c) {
				t.Errorf("scheme %s has invalid colour %q", s.ID, c)
			}
		}
	}
	for _, i := range brand.Icons() {
		svg, ok := brand.IconSVG(i.ID, "#abcdef")
		if !ok || !strings.HasPrefix(svg, "<svg") || strings.Count(svg, "<") != strings.Count(svg, ">") {
			t.Errorf("icon %s: %s", i.ID, svg)
		}
	}
	if _, ok := brand.IconSVG("shield", "javascript:"); ok {
		t.Error("invalid accent rendered")
	}
	if brand.OnAccent("#776cff") != "#ffffff" || brand.OnAccent("#ffd400") != "#111111" {
		t.Error("text on accent")
	}
	if got := brand.Mix("#000000", "#ffffff", 0.5); got != "#808080" {
		t.Errorf("mix: %s", got)
	}
	if svg := brand.InitialSVG("<", "#112233"); strings.Contains(svg, "><<") || strings.Contains(svg, ">&lt;<") {
		t.Errorf("initial svg: %s", svg)
	}
}
