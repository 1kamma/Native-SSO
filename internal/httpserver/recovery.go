package httpserver

import (
	"net/http"
	"time"
)

// recoveryEnabled hides the whole flow when email is not configured, because
// no reset link could be delivered.
func (h *handler) recoveryEnabled(w http.ResponseWriter, r *http.Request) bool {
	if h.emailEnabled(r.Context()) {
		return true
	}
	http.NotFound(w, r)
	return false
}

func (h *handler) forgotGet(w http.ResponseWriter, r *http.Request) {
	if !h.recoveryEnabled(w, r) {
		return
	}
	token, err := h.formCSRF(w, r, "nativesso_recovery_csrf", 20*time.Minute)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "forgot.html", page{Title: "Reset password", CSRF: token})
}

func (h *handler) forgotPost(w http.ResponseWriter, r *http.Request) {
	if !h.recoveryEnabled(w, r) {
		return
	}
	if !validDoubleSubmit(r, "nativesso_recovery_csrf") {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	// An account that exists costs a lookup, a token and a queued email; one that does not costs less. The answer waits
	// until a fixed time has passed so the difference cannot be measured.
	started := time.Now()
	err := h.backend.RequestPasswordReset(r.Context(), r.FormValue("identifier"), h.config.Issuer, r.RemoteAddr)
	if wait := h.config.TimingFloor - time.Since(started); wait > 0 {
		select {
		case <-time.After(wait):
		case <-r.Context().Done():
		}
	}
	if err != nil {
		h.internalError(w, err)
		return
	}
	// The answer is identical whether or not the account exists.
	h.render(w, "forgot.html", page{Title: "Reset password", CSRF: r.FormValue("csrf"), Notice: "If an account matches, a reset link is on its way. It expires in 30 minutes."})
}

func (h *handler) resetGet(w http.ResponseWriter, r *http.Request) {
	if !h.recoveryEnabled(w, r) {
		return
	}
	token := r.URL.Query().Get("token")
	if !h.backend.PasswordResetTokenValid(r.Context(), token) {
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "reset.html", page{Title: "Choose a new password", Error: "This reset link is invalid or has expired."})
		return
	}
	csrf, err := h.formCSRF(w, r, "nativesso_recovery_csrf", 20*time.Minute)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "reset.html", page{Title: "Choose a new password", CSRF: csrf, Token: token})
}

func (h *handler) resetPost(w http.ResponseWriter, r *http.Request) {
	if !h.recoveryEnabled(w, r) {
		return
	}
	if !validDoubleSubmit(r, "nativesso_recovery_csrf") {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	token, password := r.FormValue("token"), r.FormValue("password")
	fail := func(message string) {
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "reset.html", page{Title: "Choose a new password", CSRF: r.FormValue("csrf"), Token: token, Error: message})
	}
	if password != r.FormValue("confirm") {
		fail("The passwords do not match.")
		return
	}
	if err := h.backend.ResetPasswordWithToken(r.Context(), token, password, r.RemoteAddr); err != nil {
		fail(err.Error())
		return
	}
	h.setCookie(w, "nativesso_recovery_csrf", "", -time.Hour, true)
	http.Redirect(w, r, "/login?reset=1", http.StatusSeeOther)
}
