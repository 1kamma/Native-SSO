package httpserver

import (
	"fmt"
	"log/slog"
	"nativesso/internal/domain"
	"nativesso/internal/store"
	"net/http"
	"strings"
)

// Never store bearer values, challenge IDs or factor codes in attempt records.
func (h *handler) credentialAllowed(r *http.Request, key string) bool {
	wait, err := h.backend.LoginBlocked(r.Context(), key, r.RemoteAddr)
	if err != nil {
		slog.Error("credential limit unavailable", "error", err)
		return false
	}
	return wait <= 0
}

func (h *handler) credentialFailure(r *http.Request, key string) {
	if err := h.backend.RecordLoginFailure(r.Context(), key, r.RemoteAddr); err != nil {
		slog.Error("credential failure recording failed", "error", err)
	}
}

func credentialSource(r *http.Request, kind string) string {
	ip, _ := splitPeer(r.RemoteAddr)
	return store.InternalKeyMark + kind + ":" + ip.String()
}

func (h *handler) serviceCredential(r *http.Request, token string) (domain.ServiceAccount, []string, error) {
	key := credentialSource(r, "bearer")
	if !h.credentialAllowed(r, key) {
		return domain.ServiceAccount{}, nil, fmt.Errorf("credential unavailable")
	}
	account, permissions, err := h.backend.ServiceAccountByToken(r.Context(), token)
	if err != nil {
		h.credentialFailure(r, key)
	}
	return account, permissions, err
}

func (h *handler) secondFactor(r *http.Request, id, code string) error {
	key := store.InternalKeyMark + "factor:" + id
	if !h.credentialAllowed(r, key) {
		return fmt.Errorf("verification unavailable")
	}
	err := h.backend.VerifySecondFactor(r.Context(), id, code)
	if err != nil {
		h.credentialFailure(r, key)
	}
	return err
}

// webUsername makes a submitted sign-in name safe to record as an attempt key: it cannot carry the mark of the
// server's internal keys, so anonymous requests cannot fill another user's or address's budget.
func webUsername(name string) string { return strings.ReplaceAll(name, store.InternalKeyMark, "") }
