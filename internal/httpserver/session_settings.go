package httpserver

import (
	"net/http"
	"strconv"
	"time"

	"nativesso/internal/domain"
)

func (h *handler) sessionSettingsGet(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, false)
	if !ok {
		return
	}
	ss, err := h.backend.SessionSettings(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "session-settings.html", page{Title: "Session settings", User: &session.User, CSRF: session.CSRFToken, SessionSettings: &ss})
}

func (h *handler) sessionSettingsSave(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, true)
	if !ok {
		return
	}
	renderErr := func(msg string) {
		ss, _ := h.backend.SessionSettings(r.Context())
		p := page{Title: "Session settings", User: &session.User, CSRF: session.CSRFToken, SessionSettings: &ss, Error: msg}
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "session-settings.html", p)
	}
	lifetime, err := strconv.Atoi(r.FormValue("session_lifetime_minutes"))
	if err != nil || lifetime < 5 || lifetime > 44640 {
		renderErr("Session lifetime must be between 5 and 44640 minutes.")
		return
	}
	idle, err := strconv.Atoi(r.FormValue("idle_timeout_minutes"))
	if err != nil || idle < 0 || idle > 10080 || (idle > 0 && idle < 1) {
		renderErr("Idle timeout must be 0 (disabled) or between 1 and 10080 minutes.")
		return
	}
	if idle > 0 && idle >= lifetime {
		renderErr("Idle timeout must be less than the session lifetime.")
		return
	}
	ss := domain.SessionSettings{SessionLifetimeMinutes: lifetime, IdleTimeoutMinutes: idle}
	if err := h.backend.SaveSessionSettings(r.Context(), session.User.ID, ss, r.RemoteAddr); err != nil {
		h.internalError(w, err)
		return
	}
	h.sessionMu.Lock()
	h.sessionSettingsAt = time.Time{}
	h.sessionMu.Unlock()
	h.flash(w, "Session settings saved")
	http.Redirect(w, r, "/admin/session-settings", http.StatusSeeOther)
}
