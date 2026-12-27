package httpserver

import (
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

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

// logRejected logs refused requests to the protocol endpoints that NativeSSO itself answers. It sits inside the
// proxy interception, so responses of a proxied application are neither wrapped (streaming and protocol upgrades
// keep working) nor logged (they are the application's own).
func (h *handler) logRejected(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isProtocolPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		tw := &traceWriter{ResponseWriter: w}
		next.ServeHTTP(tw, r)
		if tw.status >= 400 {
			h.logRejection(r, tw.status, string(tw.body))
		}
	})
}

// logRejection writes one "request rejected" line. At most twenty lines a minute are written per client address, so
// a scan cannot fill the log, and the first dropped line is announced. The path and the detail are cut to a length
// that cannot be abused, on a character boundary.
func (h *handler) logRejection(r *http.Request, status int, detail string) {
	client := ratelimit.ClientKey(r.RemoteAddr)
	if !h.logLimiter.Allow("reject-log|"+client, 20, 20.0/60) {
		if h.logLimiter.Allow("reject-log-notice|"+client, 1, 1.0/300) {
			slog.Warn("further rejected requests from this client are not logged for a while", "remote", r.RemoteAddr)
		}
		return
	}
	level := slog.LevelWarn
	if status >= 500 {
		level = slog.LevelError
	}
	slog.Log(r.Context(), level, "request rejected", "method", r.Method, "path", cutRunes(r.URL.Path, 300), "status", status, "remote", r.RemoteAddr, "detail", cutRunes(strings.Join(strings.Fields(detail), " "), 300))
}

// cutRunes shortens s to at most n characters, never in the middle of one, and marks the cut.
func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
