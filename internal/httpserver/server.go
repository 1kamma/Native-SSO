package httpserver

import (
	"encoding/json"
	"net/http"

	"nativesso/internal/config"
	"nativesso/internal/version"
)

type handler struct {
	config config.Config
	mux    *http.ServeMux
}

func New(cfg config.Config) http.Handler {
	h := &handler{config: cfg, mux: http.NewServeMux()}
	h.mux.HandleFunc("GET /health/live", h.health)
	h.mux.HandleFunc("GET /health/ready", h.health)
	h.mux.HandleFunc("GET /.well-known/openid-configuration", h.notImplementedDiscovery)
	h.mux.HandleFunc("GET /", h.index)
	return securityHeaders(h)
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *handler) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version.String()})
}

func (h *handler) index(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name":    "NativeSSO",
		"version": version.String(),
		"status":  "foundation",
		"issuer":  h.config.Issuer,
	})
}

func (h *handler) notImplementedDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusNotImplemented, map[string]string{
		"error": "OIDC provider is not enabled in the foundation milestone",
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
