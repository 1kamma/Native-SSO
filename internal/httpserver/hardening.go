package httpserver

import (
	"net/http"
	"net/url"
	"strings"

	"nativesso/internal/ratelimit"
)

// ---- rate limiting for unauthenticated, state-creating endpoints ----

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
	case p == "/login/forgot" || p == "/login/reset" || p == "/setup" || p == "/verify-email":
		return limitClass{"recovery", 20, 0.1}, r.Method == http.MethodPost
	case strings.HasPrefix(p, outpostPrefix+"start"), strings.HasPrefix(p, "/login/social/"), strings.HasPrefix(p, "/login/saml/"):
		return limitClass{"login-start", 60, 1}, true
	case p == "/login" || p == "/login/mfa" || p == "/login/challenge" || p == "/step-up/totp" || p == "/login/passkey/finish":
		// Credential guesses. The database budgets are the real limit; this keeps a flood from costing an Argon2 run
		// or an audit row per request.
		return limitClass{"credential", 60, 1}, r.Method == http.MethodPost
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
			allowed := h.limiter.Allow(class.name+"|"+ratelimit.ClientKey(r.RemoteAddr), class.burst, class.rate)
			// A coarser per-/48 bucket (64 times the capacity) stops a holder of many /64s from rotating past the limit.
			if coarse := ratelimit.CoarseKey(r.RemoteAddr); allowed && coarse != "" {
				allowed = h.limiter.Allow(class.name+"|"+coarse, class.burst*64, class.rate*64)
			}
			if !allowed {
				h.logRejection(r, http.StatusTooManyRequests, "too many requests ("+class.name+")")
				w.Header().Set("Retry-After", "30")
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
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
		if hsts {
			hd.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// popupSignInCOOP relaxes Cross-Origin-Opener-Policy from same-origin to unsafe-none on the pages of the sign-in flow of an
// application that opted in ("Allow sign-in in a popup window"). Some clients (HashiCorp Vault) open the sign-in in a popup
// and poll window.closed; same-origin severs that link and they report the window as closed. Only the pages that serve the
// flow are affected: /oauth2/authorize and the login, second-factor and step-up pages, and only when the application they
// serve is known (client_id, or the return path of the sign-in, or the pending second-factor challenge) and has the flag.
// Anything unknown or doubtful keeps same-origin.
func (h *handler) popupSignInCOOP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id := h.signInClientID(r); id != "" && h.backend.OIDCClientAllowsPopup(r.Context(), id) {
			w.Header().Set("Cross-Origin-Opener-Policy", "unsafe-none")
		}
		next.ServeHTTP(w, r)
	})
}

// signInClientID names the OIDC application the request's sign-in page serves, or "".
func (h *handler) signInClientID(r *http.Request) string {
	switch r.URL.Path {
	case "/oauth2/authorize":
		if r.Method == http.MethodPost {
			return r.PostFormValue("client_id")
		}
		return r.URL.Query().Get("client_id")
	case "/login", "/login/challenge", "/step-up", "/step-up/totp":
		return authorizeClientID(r.FormValue("next"))
	case "/login/mfa":
		if c, err := r.Cookie("nativesso_mfa_challenge"); err == nil && c.Value != "" {
			return authorizeClientID(h.backend.MFAChallengeNext(r.Context(), c.Value))
		}
	}
	return ""
}

// authorizeClientID returns the client_id of a local /oauth2/authorize return path, and "" for any other value.
func authorizeClientID(next string) string {
	if !strings.HasPrefix(next, "/oauth2/authorize") || safeNext(next) == "" {
		return ""
	}
	u, err := url.Parse(next)
	if err != nil || u.Path != "/oauth2/authorize" {
		return ""
	}
	return u.Query().Get("client_id")
}
