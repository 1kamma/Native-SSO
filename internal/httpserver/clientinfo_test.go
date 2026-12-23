package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"nativesso/internal/config"
	"nativesso/internal/store"
)

func TestClientInfoTrustsOnlyConfiguredProxies(t *testing.T) {
	trusted, err := config.ParseTrustedProxies("10.0.0.0/8, 127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	var gotAddr string
	var gotMeta map[string]string
	h := clientInfo(trusted, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAddr = r.RemoteAddr
		gotMeta, _ = store.RequestMetaFrom(r.Context())
	}))
	run := func(peer string, headers map[string]string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	run("10.1.2.3:5555", map[string]string{"X-Forwarded-For": "203.0.113.9, 10.9.9.9", "X-Request-Id": "req-1", "X-SSL-Client-Fingerprint": "AB:CD", "User-Agent": "curl/8"})
	if gotAddr != "203.0.113.9:5555" {
		t.Errorf("client address %q", gotAddr)
	}
	if gotMeta["request_id"] != "req-1" || gotMeta["client_cert_fingerprint"] != "AB:CD" || gotMeta["user_agent"] != "curl/8" || gotMeta["peer"] != "10.1.2.3" {
		t.Errorf("meta %v", gotMeta)
	}
	// a client behind the proxy cannot prepend a forged hop: the rightmost untrusted address wins
	run("10.1.2.3:1", map[string]string{"X-Forwarded-For": "1.1.1.1, 198.51.100.7"})
	if gotAddr != "198.51.100.7:1" {
		t.Errorf("forged hop believed: %q", gotAddr)
	}
	run("10.1.2.3:1", map[string]string{"X-Forwarded-For": "198.51.100.7", "Forwarded": "for=192.0.2.1"})
	if gotAddr != "198.51.100.7:1" {
		t.Errorf("mixed header families: %q", gotAddr)
	}
	// an untrusted peer's headers are ignored entirely
	run("198.51.100.20:9", map[string]string{"X-Forwarded-For": "1.2.3.4", "X-SSL-Client-Fingerprint": "FORGED"})
	if gotAddr != "198.51.100.20:9" || gotMeta["client_cert_fingerprint"] != "" {
		t.Errorf("untrusted peer believed: %q %v", gotAddr, gotMeta)
	}
	run("127.0.0.1:2", map[string]string{"Forwarded": `for="[2001:db8::5]:4711";proto=https`})
	if gotAddr != "[2001:db8::5]:2" {
		t.Errorf("Forwarded header: %q", gotAddr)
	}
	run("10.1.2.3:3", map[string]string{"X-Forwarded-For": "garbage"})
	if gotAddr != "10.1.2.3:3" {
		t.Errorf("malformed header changed address: %q", gotAddr)
	}
	if _, err = config.ParseTrustedProxies("nonsense"); err == nil {
		t.Error("bad list accepted")
	}
}
