package httpserver

import (
	"log/slog"
	"net/http"
	"strings"

	"nativesso/internal/ratelimit"
)

// Requests to the protocol endpoints (SAML, OAuth/OIDC, SCIM, the API and the application proxy) that NativeSSO
// refuses used to leave no trace unless SAML debug capture was on: an unknown SAML provider, a bad client secret and
// a redirect URI that does not match all just answered with an error. Each refusal is now one log line with the
// method, the path (never the query: it carries SAML requests, codes and state), the status and the start of the
// error text, which the caller was shown anyway.
var rejectionLogPrefixes = []string{"/saml/", "/oauth2/", "/scim/", "/api/", outpostPrefix, "/pks/", "/hkp/"}

func isProtocolPath(path string) bool {
	for _, prefix := range rejectionLogPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// logRejected logs refused requests to the protocol endpoints. At most twenty lines a minute are written per client
// address, so a scan cannot fill the log, and the first dropped line is announced.
func (h *handler) logRejected(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isProtocolPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		tw := &traceWriter{ResponseWriter: w}
		next.ServeHTTP(tw, r)
		if tw.status < 400 {
			return
		}
		key := "reject-log|" + ratelimit.ClientKey(r.RemoteAddr)
		if !h.limiter.Allow(key, 20, 20.0/60) {
			if h.limiter.Allow("reject-log-notice|"+ratelimit.ClientKey(r.RemoteAddr), 1, 1.0/300) {
				slog.Warn("further rejected requests from this client are not logged for a while", "remote", r.RemoteAddr)
			}
			return
		}
		detail := strings.Join(strings.Fields(string(tw.body)), " ")
		if len(detail) > 300 {
			detail = detail[:300] + "…"
		}
		level := slog.LevelWarn
		if tw.status >= 500 {
			level = slog.LevelError
		}
		slog.Log(r.Context(), level, "request rejected", "method", r.Method, "path", r.URL.Path, "status", tw.status, "remote", r.RemoteAddr, "detail", detail)
	})
}
