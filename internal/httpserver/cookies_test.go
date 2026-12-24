package httpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nativesso/internal/config"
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
	// R-8: outpost cookies of an application on plain HTTP survive (they are not Secure, so never prefixed)
	req2 := httptest.NewRequest("GET", "https://sso.example.com/", nil)
	req2.Header.Add("Cookie", "nativesso_outpost=app-session; nativesso_outpost_state=s")
	seen = nil
	handler.ServeHTTP(httptest.NewRecorder(), req2)
	if got := strings.Join(seen, ","); !strings.Contains(got, "nativesso_outpost=app-session") || !strings.Contains(got, "nativesso_outpost_state=s") {
		t.Errorf("outpost cookies were dropped: %s", got)
	}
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
