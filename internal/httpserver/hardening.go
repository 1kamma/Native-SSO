package httpserver

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ---- rate limiting for unauthenticated, state-creating endpoints ----

type bucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter is a per-key token bucket with a bounded key set, so an attacker
// cannot grow it without limit by varying the key.
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

const maxLimiterKeys = 50000

func newRateLimiter() *rateLimiter { return &rateLimiter{buckets: map[string]*bucket{}} }

func (l *rateLimiter) allow(key string, burst int, perSecond float64) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) >= maxLimiterKeys {
		for k, b := range l.buckets { if now.Sub(b.last) > 5*time.Minute { delete(l.buckets, k) } }
		if len(l.buckets) >= maxLimiterKeys { l.buckets = map[string]*bucket{} }
	}
	b := l.buckets[key]
	if b == nil { b = &bucket{tokens: float64(burst), last: now}; l.buckets[key] = b }
	b.tokens += now.Sub(b.last).Seconds() * perSecond
	if b.tokens > float64(burst) { b.tokens = float64(burst) }
	b.last = now
	if b.tokens < 1 { return false }
	b.tokens--
	return true
}

type limitClass struct {
	name  string
	burst int
	rate  float64 // tokens per second
}

// limitFor classifies requests that anyone can make without signing in and
// that write to the database, run signatures, or cost real CPU.
func limitFor(r *http.Request) (limitClass, bool) {
	p := r.URL.Path
	switch {
	case p == "/login/forgot" || p == "/login/reset" || p == "/setup":
		return limitClass{"recovery", 20, 0.1}, r.Method == http.MethodPost
	case strings.HasPrefix(p, outpostPrefix+"start"), strings.HasPrefix(p, "/login/social/"), strings.HasPrefix(p, "/login/saml/"):
		return limitClass{"login-start", 60, 1}, true
	case p == "/login/passkey/begin":
		return limitClass{"passkey", 30, 0.5}, true
	case strings.HasPrefix(p, "/pki/crl/"), strings.HasPrefix(p, "/pki/ocsp/"):
		return limitClass{"pki", 120, 4}, true
	case p == "/oauth2/token" || p == "/oauth2/revoke":
		return limitClass{"oauth", 300, 10}, true
	case strings.HasPrefix(p, "/hkp/") || strings.HasPrefix(p, "/pks/"):
		return limitClass{"hkp", 60, 1}, true
	case p == "/saml/sso" || p == "/saml/slo" || strings.HasPrefix(p, "/saml/sp/"):
		return limitClass{"saml", 120, 2}, true
	}
	return limitClass{}, false
}

func (h *handler) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if class, ok := limitFor(r); ok {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil { host = r.RemoteAddr }
			if !h.limiter.allow(class.name+"|"+host, class.burst, class.rate) {
				w.Header().Set("Retry-After", "30")
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---- first-run setup token ----

// initSetupToken arms the /setup page: until the first administrator exists, the
// request must carry a token that is logged once at start (or given in
// NATIVESSO_SETUP_TOKEN). Without it the first visitor to a new server would
// become its administrator.
func (h *handler) initSetupToken() {
	initialized, err := h.backend.Initialized(context.Background())
	if err == nil && initialized { return }
	token := strings.TrimSpace(h.config.SetupToken)
	if token == "" {
		generated, gerr := randomToken()
		if gerr != nil { return }
		token = generated
	}
	h.setupToken = token
	slog.Warn("NativeSSO is not set up yet. Open /setup and enter this one-time setup token to create the first administrator", "setup_token", token)
}

func (h *handler) setupTokenOK(r *http.Request) bool {
	if h.setupToken == "" { return true }
	got := strings.TrimSpace(r.FormValue("setup_token"))
	return len(got) == len(h.setupToken) && subtle.ConstantTimeCompare([]byte(got), []byte(h.setupToken)) == 1
}

// ---- security headers ----

func securityHeadersFor(issuer string, next http.Handler) http.Handler {
	hsts := strings.HasPrefix(issuer, "https://")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", baseCSP)
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		if hsts { hd.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains") }
		next.ServeHTTP(w, r)
	})
}
