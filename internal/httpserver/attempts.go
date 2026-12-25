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
// reserveCredential reserves one attempt against the budgets of key before the credential is checked, so
// concurrent requests cannot all pass a limit that only counts finished failures. The caller settles the
// reservation with Fail or Release; ok is false when the request must be refused.
func (h *handler) reserveCredential(r *http.Request, key string) (*store.AttemptReservation, bool) {
	wait, reservation, err := h.backend.ReserveLogin(r.Context(), key, r.RemoteAddr)
	if err != nil {
		slog.Error("credential limit unavailable", "error", err)
		return nil, false
	}
	return reservation, wait <= 0
}

func credentialSource(r *http.Request, kind string) string {
	ip, _ := splitPeer(r.RemoteAddr)
	return store.InternalKeyMark + kind + ":" + ip.String()
}

func (h *handler) serviceCredential(r *http.Request, token string) (domain.ServiceAccount, []string, error) {
	key := credentialSource(r, "bearer")
	reservation, ok := h.reserveCredential(r, key)
	if !ok {
		return domain.ServiceAccount{}, nil, fmt.Errorf("credential unavailable")
	}
	account, permissions, err := h.backend.ServiceAccountByToken(r.Context(), token)
	reservation.Settle(err)
	return account, permissions, err
}

func (h *handler) secondFactor(r *http.Request, id, code string) error {
	key := store.InternalKeyMark + "factor:" + id
	reservation, ok := h.reserveCredential(r, key)
	if !ok {
		return fmt.Errorf("verification unavailable")
	}
	err := h.backend.VerifySecondFactor(r.Context(), id, code)
	reservation.Settle(err)
	return err
}

// webUsername makes a submitted sign-in name safe to record as an attempt key: it cannot carry the mark of the
// server's internal keys, so anonymous requests cannot fill another user's or address's budget.
func webUsername(name string) string { return strings.ReplaceAll(name, store.InternalKeyMark, "") }
