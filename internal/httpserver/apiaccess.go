package httpserver

import (
	"fmt"
	"net/http"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/store"
)

// tokenLifetimes are the lifetimes offered for a temporary API token.
var tokenLifetimes = map[string]time.Duration{"15m": 15 * time.Minute, "1h": time.Hour, "8h": 8 * time.Hour, "24h": 24 * time.Hour}

// tokenFreshness works out how long a personal token minted at now may live under the administrator policy that
// governs the user. policyApplies is false when no policy with an MFA max age covers the user, in which case there
// is no cap. Otherwise remaining is what is left of the freshness window opened by the session's last MFA or
// step-up; zero or less means the user must step up again first.
func tokenFreshness(decision domain.AuthenticationDecision, session domain.Session, now time.Time) (remaining time.Duration, policyApplies bool) {
	if !decision.RequireMFA || decision.MaxAgeMinutes < 1 {
		return 0, false
	}
	if session.MFAAt == nil {
		return 0, true
	}
	return session.MFAAt.Add(time.Duration(decision.MaxAgeMinutes) * time.Minute).Sub(now), true
}

// cappedTokenLifetime returns the lifetime to use and whether it was shortened by the freshness window. A window
// too short for the shortest token counts as stale.
func cappedTokenLifetime(requested, remaining time.Duration) (time.Duration, bool, error) {
	if remaining < store.MinUserAPITokenLifetime {
		return 0, false, fmt.Errorf("your multifactor authentication is too old to create a token under the administrator policy: reload the page, complete step-up authentication, and try again")
	}
	if remaining < requested {
		return remaining, true, nil
	}
	return requested, false, nil
}

// apiAccessPage describes what the signed-in user can do through the API and lists their temporary tokens.
func (h *handler) apiAccessPage(r *http.Request, session domain.Session) (page, error) {
	tokens, err := h.backend.ListUserAPITokens(r.Context(), session.User.ID)
	if err != nil {
		return page{}, err
	}
	granted := []string{}
	for _, permission := range apiPermissionNames() {
		if ok, perr := h.backend.HasPermission(r.Context(), session.User.ID, permission); perr == nil && ok {
			granted = append(granted, permission)
		}
	}
	adminHome := ""
	if home := h.adminLanding(r.Context(), session.User.ID); home != selfServicePath {
		adminHome = home
	}
	data := page{Title: "My API access", User: &session.User, CSRF: session.CSRFToken, UserAPITokens: tokens, MyAPIPermissions: granted, AdminHome: adminHome}
	if decision, derr := h.backend.EvaluateAuthenticationPolicy(r.Context(), session.User.ID, "admin"); derr == nil {
		if remaining, applies := tokenFreshness(decision, session, time.Now()); applies && remaining >= store.MinUserAPITokenLifetime {
			data.APITokenCapUntil = time.Now().Add(remaining)
		}
	}
	return data, nil
}

func (h *handler) apiAccess(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login?next=/account/api", http.StatusSeeOther)
		return
	}
	data, err := h.apiAccessPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "api_access.html", data)
}

func (h *handler) renderAPIAccessError(w http.ResponseWriter, r *http.Request, session domain.Session, status int, problem string) {
	data, err := h.apiAccessPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.Error = problem
	w.WriteHeader(status)
	h.render(w, "api_access.html", data)
}

// apiTokenCreate makes a temporary token that acts as the signed-in user. Like other changes to how an account
// can be used, it asks for the password or a second factor again, so a borrowed session cannot mint one.
func (h *handler) apiTokenCreate(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	lifetime, known := tokenLifetimes[r.FormValue("lifetime")]
	if !known {
		h.renderAPIAccessError(w, r, session, http.StatusBadRequest, "Choose how long the token should last.")
		return
	}
	if err := h.verifyAccountSecurity(r, session, r.FormValue("verification")); err != nil {
		h.renderAPIAccessError(w, r, session, http.StatusForbidden, "Your current password, authenticator code, or recovery code was not accepted.")
		return
	}
	// The administrator policy's MFA max age also bounds what a token can do on its own: a token cannot outlive the
	// freshness of the step-up that minted it. Without such a policy the usual limits apply.
	shortened := false
	decision, derr := h.backend.EvaluateAuthenticationPolicy(r.Context(), session.User.ID, "admin")
	if derr != nil {
		h.internalError(w, derr)
		return
	}
	if remaining, applies := tokenFreshness(decision, session, time.Now()); applies {
		var cerr error
		if lifetime, shortened, cerr = cappedTokenLifetime(lifetime, remaining); cerr != nil {
			h.renderAPIAccessError(w, r, session, http.StatusPreconditionRequired, cerr.Error())
			return
		}
	}
	issued, token, err := h.backend.CreateUserAPIToken(r.Context(), session.User.ID, r.FormValue("name"), lifetime, r.RemoteAddr)
	if err != nil {
		h.renderAPIAccessError(w, r, session, http.StatusBadRequest, err.Error())
		return
	}
	h.notify(r, session.User.ID, "A personal API token was created for your account.")
	data, err := h.apiAccessPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.NewAPIToken, data.NewAPITokenExpiry, data.NewAPITokenShortened = token, issued.ExpiresAt, shortened
	h.render(w, "api_access.html", data)
}

func (h *handler) apiTokenRevoke(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := h.backend.RevokeUserAPIToken(r.Context(), session.User.ID, r.FormValue("token_id"), r.RemoteAddr); err != nil {
		h.renderAPIAccessError(w, r, session, http.StatusBadRequest, err.Error())
		return
	}
	h.flash(w, "Token revoked")
	http.Redirect(w, r, "/account/api", http.StatusSeeOther)
}
