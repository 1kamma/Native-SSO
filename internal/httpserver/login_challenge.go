package httpserver

import (
	"net/http"
	"time"

	"nativesso/internal/domain"
)

const challengeCookie = "nativesso_login_challenge"

// showRADIUSChallenge asks the user to answer an external RADIUS server's
// Access-Challenge (for example a one-time code). The pending state is held
// server-side; the browser only carries an opaque one-time token.
func (h *handler) showRADIUSChallenge(w http.ResponseWriter, r *http.Request, challenge *domain.RADIUSChallenge, next string) {
	csrf, err := newSignedToken()
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.setCookie(w, challengeCookie, challenge.Token, 3*time.Minute, true)
	h.setCookie(w, "nativesso_challenge_csrf", csrf, 3*time.Minute, true)
	h.render(w, "login_challenge.html", page{Title: "Verify sign in", CSRF: csrf, Notice: challenge.Message, Next: next})
}

func (h *handler) loginChallengePost(w http.ResponseWriter, r *http.Request) {
	if !validDoubleSubmit(r, "nativesso_challenge_csrf") {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	cookie, err := r.Cookie(challengeCookie)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	next := safeNext(r.FormValue("next"))
	h.setCookie(w, challengeCookie, "", -time.Hour, true)
	user, again, username, err := h.backend.ContinueRADIUSChallenge(r.Context(), cookie.Value, r.FormValue("answer"))
	if err != nil {
		if username != "" {
			_ = h.backend.RecordLoginFailure(r.Context(), webUsername(username), r.RemoteAddr)
		}
		csrf, err := h.formCSRF(w, r, "nativesso_login_csrf", 20*time.Minute)
		if err != nil {
			h.internalError(w, err)
			return
		}
		h.render(w, "login.html", h.withSocial(r, page{Title: "Sign in", CSRF: csrf, Next: next, Error: "Verification failed. Sign in again."}))
		return
	}
	if again != nil {
		h.showRADIUSChallenge(w, r, again, next)
		return
	}
	_ = h.backend.RecordLoginSuccess(r.Context(), user.ID, user.Username, user.Email, r.RemoteAddr, h.emailEnabled(r.Context()))
	h.finishLogin(w, r, user, next, h.backend.PasswordSource(r.Context(), user.ID), func(message string) {
		csrf, err := h.formCSRF(w, r, "nativesso_login_csrf", 20*time.Minute)
		if err != nil {
			h.internalError(w, err)
			return
		}
		h.render(w, "login.html", h.withSocial(r, page{Title: "Sign in", CSRF: csrf, Next: next, Error: message}))
	})
}
