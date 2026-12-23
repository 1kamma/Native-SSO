package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"nativesso/internal/domain"
)

// Idle sign-out. The server's idle clock is the only one: every request resets
// it, and the browser reports user activity (typing, scrolling, clicking) on
// pages that make no requests through POST /session/activity. At the
// deadline the page asks GET /session/idle, which does not reset the clock,
// so activity in another tab keeps the session; once the time is up that call
// ends the session and the page replaces itself with the sign-in page.

const idleStatusPath = "/session/idle"

// endIdleSession removes the browser's session cookies after the server ended
// an idle session, and explains it on the sign-in page.
func (h *handler) endIdleSession(w http.ResponseWriter, ctx context.Context, session domain.Session, minutes int) {
	h.setCookie(w, "nativesso_session", "", -time.Hour, true)
	h.setCookie(w, "nativesso_idle_hint", "", -time.Hour, false)
	h.flash(w, fmt.Sprintf("You were signed out after %d minute%s without activity.", minutes, map[bool]string{true: "", false: "s"}[minutes == 1]))
	_ = h.backend.Audit(context.WithoutCancel(ctx), session.User.ID, "auth.session_idle_timeout", "", map[string]any{"idle_timeout_minutes": minutes})
}

// idleStatus reports whether the browser's session is still active and how
// many seconds of idleness it has left. It never extends the session.
func (h *handler) idleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	reply := func(active bool, remaining time.Duration) {
		_ = json.NewEncoder(w).Encode(map[string]any{"active": active, "remaining_seconds": int(remaining.Seconds())})
	}
	cookie, err := r.Cookie("nativesso_session")
	if err != nil {
		reply(false, 0)
		return
	}
	session, err := h.backend.Session(r.Context(), cookie.Value)
	if err != nil {
		h.setCookie(w, "nativesso_idle_hint", "", -time.Hour, false)
		reply(false, 0)
		return
	}
	ss := h.cachedSessionSettings(r.Context())
	remaining, active, err := h.backend.SessionIdleRemaining(r.Context(), cookie.Value, ss.IdleTimeoutMinutes)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if !active {
		h.endIdleSession(w, r.Context(), session, ss.IdleTimeoutMinutes)
	}
	reply(active, remaining)
}

// idleActivity records user activity on a page that made no request; the
// session middleware has already reset the idle clock. It answers like
// idleStatus so the page learns its new deadline.
func (h *handler) idleActivity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_, ok := currentSession(r)
	minutes := h.cachedSessionSettings(r.Context()).IdleTimeoutMinutes
	_ = json.NewEncoder(w).Encode(map[string]any{"active": ok, "remaining_seconds": minutes * 60})
}
