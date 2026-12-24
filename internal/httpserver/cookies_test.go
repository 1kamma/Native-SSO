package httpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/domain"
)

// A-7 (1): over HTTPS the site-wide cookies are sent as __Host-<name>, handlers keep seeing the plain names,
// and an unprefixed session or CSRF cookie (which only a sibling subdomain could have planted) is ignored.
func TestHostCookiePrefix(t *testing.T) {
	var seen []string
	h := &handler{config: config.Config{Issuer: "https://sso.example.com"}}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, c := range r.Cookies() {
			seen = append(seen, c.Name+"="+c.Value)
		}
		h.setCookie(w, "nativesso_session", "tok", time.Hour, true)
		h.setCookie(w, "nativesso_idle_hint", "10", time.Hour, false)
		http.SetCookie(w, &http.Cookie{Name: "nativesso_saml_state", Value: "s", Path: "/saml/sp/", Secure: true})
		http.SetCookie(w, &http.Cookie{Name: "nativesso_other", Value: "d", Path: "/", Domain: "example.com", Secure: true})
		w.WriteHeader(200)
	})
	handler := hostCookies("https://sso.example.com", inner)
	req := httptest.NewRequest("GET", "https://sso.example.com/", nil)
	req.Header.Add("Cookie", "nativesso_session=planted; __Host-nativesso_login_csrf=real; theme=dark; nativesso_idle_hint=5")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	got := strings.Join(seen, ",")
	if strings.Contains(got, "planted") {
		t.Errorf("a planted unprefixed session cookie reached the handler: %s", got)
	}
	if !strings.Contains(got, "nativesso_login_csrf=real") || !strings.Contains(got, "theme=dark") || !strings.Contains(got, "nativesso_idle_hint=5") {
		t.Errorf("cookies were lost: %s", got)
	}
	var names []string
	for _, line := range rec.Header().Values("Set-Cookie") {
		name, _, _ := strings.Cut(line, "=")
		names = append(names, name)
	}
	want := []string{"__Host-nativesso_session", "nativesso_idle_hint", "nativesso_saml_state", "nativesso_other"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("Set-Cookie names %v, want %v", names, want)
	}
}

func TestHostCookiesAreOffForPlainHTTP(t *testing.T) {
	called := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true })
	rec := httptest.NewRecorder()
	hostCookies("http://localhost:8080", inner).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if !called {
		t.Fatal("inner handler not called")
	}
}

// A-7 (2): anonymous double-submit tokens are signed, so a planted well-formed cookie is not accepted.
func TestAnonymousCSRFTokensAreSigned(t *testing.T) {
	setCSRFKey([]byte("0123456789abcdef0123456789abcdef"))
	token, err := newSignedToken()
	if err != nil || !validSignedToken(token) {
		t.Fatalf("a freshly issued token is not valid: %v", err)
	}
	random, _, _ := strings.Cut(token, ".")
	for _, bad := range []string{random, random + ".AAAAAAAAAAAAAAAAAAAAAA", "x." + strings.Split(token, ".")[1], "", "."} {
		if validSignedToken(bad) {
			t.Errorf("%q was accepted", bad)
		}
	}
	form := httptest.NewRequest("POST", "/login", strings.NewReader("csrf="+random))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.AddCookie(&http.Cookie{Name: "nativesso_login_csrf", Value: random})
	if validDoubleSubmit(form, "nativesso_login_csrf") {
		t.Error("an attacker-chosen token that matches in cookie and form was accepted")
	}
}

// R-8 / R-13: outpost cookies. For an http:// application behind an https identity provider the plain cookie is the
// genuine one and must work (no sign-in loop); for an https application a plain cookie could have been planted from a
// sibling subdomain and must be ignored, while the __Host- one is trusted.
func TestOutpostCookiesFollowTheApplicationScheme(t *testing.T) {
	h := &handler{config: config.Config{Issuer: "https://sso.example.com"}}
	var seen *http.Request
	chain := hostCookies("https://sso.example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r }))
	through := func(cookie string) *http.Request {
		req := httptest.NewRequest("GET", "https://app.example.com/", nil)
		req.Header.Add("Cookie", cookie)
		chain.ServeHTTP(httptest.NewRecorder(), req)
		return seen
	}
	httpApp := domain.ProxyApp{ExternalURL: "http://app.internal"}
	httpsApp := domain.ProxyApp{ExternalURL: "https://app.example.com"}

	r := through("nativesso_outpost=plain-session; nativesso_outpost_state=plain-state")
	if v, ok := h.outpostCookieValue(r, httpApp, outpostCookie); !ok || v != "plain-session" {
		t.Errorf("an http application lost its session cookie: %q %v", v, ok)
	}
	if v, ok := h.outpostCookieValue(r, httpApp, outpostStateCookie); !ok || v != "plain-state" {
		t.Errorf("an http application lost its state cookie: %q %v", v, ok)
	}
	if v, ok := h.outpostCookieValue(r, httpsApp, outpostCookie); ok {
		t.Errorf("a planted plain cookie was trusted for an https application: %q", v)
	}
	if v, ok := h.outpostCookieValue(r, httpsApp, outpostStateCookie); ok {
		t.Errorf("a planted plain state cookie was trusted for an https application: %q", v)
	}

	r = through("__Host-nativesso_outpost=real-session; __Host-nativesso_outpost_state=real-state")
	if v, ok := h.outpostCookieValue(r, httpsApp, outpostCookie); !ok || v != "real-session" {
		t.Errorf("an https application lost its prefixed session cookie: %q %v", v, ok)
	}
	if v, ok := h.outpostCookieValue(r, httpsApp, outpostStateCookie); !ok || v != "real-state" {
		t.Errorf("an https application lost its prefixed state cookie: %q %v", v, ok)
	}
	// planting a value next to the real one must not replace it
	r = through("nativesso_outpost=attacker; __Host-nativesso_outpost=real-session")
	if v, _ := h.outpostCookieValue(r, httpsApp, outpostCookie); v != "real-session" {
		t.Errorf("a planted cookie displaced the real one: %q", v)
	}
}

// A-17: a password-reset request is answered after the timing floor, whether or not anything was done.
func TestForgotPasswordAnswerWaitsForTheTimingFloor(t *testing.T) {
	cfg := config.Config{Issuer: "https://sso.example.com", SMTPHost: "smtp.example.com", SMTPPort: "587", SMTPFrom: "x@example.com", SMTPTLSMode: "starttls", TimingFloor: 300 * time.Millisecond}
	handler := New(cfg, fakeBackend{})
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest("GET", "https://sso.example.com/login/forgot", nil))
	var cookie *http.Cookie
	for _, c := range get.Result().Cookies() {
		if strings.HasSuffix(c.Name, "nativesso_recovery_csrf") {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("no CSRF cookie: %d %s", get.Code, get.Body.String())
	}
	post := func(identifier string) time.Duration {
		req := httptest.NewRequest("POST", "https://sso.example.com/login/forgot", strings.NewReader("csrf="+cookie.Value+"&identifier="+identifier))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		start := time.Now()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "a reset link is on its way") {
			t.Fatalf("forgot: %d %s", rec.Code, rec.Body.String())
		}
		return time.Since(start)
	}
	for _, id := range []string{"someone-real", "nobody-here"} {
		if took := post(id); took < 290*time.Millisecond {
			t.Errorf("%s was answered in %v, below the floor", id, took)
		}
	}
}
