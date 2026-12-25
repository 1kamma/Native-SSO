package httpserver

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/mfa"
)

func (h *handler) accountSecurity(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login?next=/account/security", http.StatusSeeOther)
		return
	}
	data, err := h.accountSecurityPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "account_security.html", data)
}

// notify emails the user that a sign-in related setting changed, when email is available.
func (h *handler) notify(r *http.Request, userID, what string) {
	if h.emailEnabled(r.Context()) {
		h.backend.NotifyAccountChange(r.Context(), userID, what, r.RemoteAddr)
	}
}

func (h *handler) updateOwnProfile(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := h.backend.UpdateOwnDisplayName(r.Context(), session.User.ID, r.FormValue("display_name"), r.RemoteAddr); err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Profile updated")
	http.Redirect(w, r, "/account/security", http.StatusSeeOther)
}

// changeOwnPassword replaces the signed-in user's password. Every session ends
// with it, so the user is sent to sign in again.
func (h *handler) changeOwnPassword(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.FormValue("new_password") != r.FormValue("confirm_password") {
		h.renderAccountSecurityError(w, r, session, "The new password and its confirmation differ.")
		return
	}
	if err := h.backend.ChangeOwnPassword(r.Context(), session.User.ID, r.FormValue("current_password"), r.FormValue("second_factor"), r.FormValue("new_password"), r.RemoteAddr); err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.notify(r, session.User.ID, "Your password was changed and every session was signed out.")
	h.setCookie(w, "nativesso_session", "", -time.Hour, true)
	h.flash(w, "Password changed. Please sign in again.")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// setMFAPreference stores the user's choice between the default sign-in
// (a second factor when one is enrolled or policy asks) and always requiring one.
func (h *handler) setMFAPreference(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	always := r.FormValue("mode") == "always"
	if status, err := h.backend.MFAStatus(r.Context(), session.User.ID); err != nil {
		h.internalError(w, err)
		return
	} else if !always && status.Always {
		if err := h.verifyAccountSecurity(r, session, r.FormValue("verification")); err != nil {
			h.renderAccountSecurityError(w, r, session, "Your current password, authenticator code, or recovery code is required to relax sign-in requirements.")
			return
		}
	}
	if err := h.backend.SetMFAAlways(r.Context(), session.User.ID, always, r.RemoteAddr); err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Sign-in requirement updated")
	http.Redirect(w, r, "/account/security", http.StatusSeeOther)
}

// revokeSession ends one other session of the user, or all of them with id "others".
func (h *handler) revokeSession(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	cookie, err := r.Cookie("nativesso_session")
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if id := r.FormValue("session_id"); id == "others" {
		_, err = h.backend.RevokeOtherSessions(r.Context(), session.User.ID, cookie.Value, r.RemoteAddr)
	} else {
		err = h.backend.RevokeUserSession(r.Context(), session.User.ID, id, cookie.Value, r.RemoteAddr)
	}
	if err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Session ended")
	http.Redirect(w, r, "/account/security", http.StatusSeeOther)
}

func (h *handler) beginTOTP(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	status, err := h.backend.MFAStatus(r.Context(), session.User.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	// Starting (or replacing) an authenticator needs proof even when none is enrolled yet: a borrowed session
	// must not be able to attach its own authenticator and lock the owner out.
	proof := r.FormValue("verification")
	if proof == "" {
		proof = r.FormValue("current_code")
	}
	if err = h.verifyAccountSecurity(r, session, proof); err != nil {
		message := "Your current password is required to set up an authenticator."
		switch {
		case status.Enabled:
			message = "A current authenticator or recovery code is required to replace MFA."
		case status.Passkeys > 0:
			// verifyAccountSecurity asks for a passkey sign-in within the last few minutes, not a password
			message = "Sign in again with your passkey, then set up the authenticator within " + strconv.Itoa(int(recentMFA.Minutes())) + " minutes."
		}
		h.renderAccountSecurityError(w, r, session, message)
		return
	}
	secret, err := h.backend.BeginTOTPEnrollment(r.Context(), session.User.ID, r.RemoteAddr)
	if err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	data, err := h.accountSecurityPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.TOTPSecret = secret
	data.TOTPURI = mfa.ProvisioningURI("NativeSSO", session.User.Username, secret)
	h.render(w, "account_security.html", data)
}

func (h *handler) activateTOTP(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	codes, err := h.backend.ActivateTOTP(r.Context(), session.User.ID, strings.TrimSpace(r.FormValue("code")), r.RemoteAddr)
	if err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.notify(r, session.User.ID, "An authenticator application was set up for your account.")
	data, err := h.accountSecurityPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.RecoveryCodes = codes
	h.render(w, "account_security.html", data)
}

func (h *handler) disableMFA(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := h.backend.DisableMFA(r.Context(), session.User.ID, strings.TrimSpace(r.FormValue("code")), r.RemoteAddr); err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Authenticator disabled")
	http.Redirect(w, r, "/account/security", http.StatusSeeOther)
}

func (h *handler) accountSecurityPage(r *http.Request, session domain.Session) (page, error) {
	status, err := h.backend.MFAStatus(r.Context(), session.User.ID)
	if err != nil {
		return page{}, err
	}
	passkeys, err := h.backend.ListPasskeyCredentials(r.Context(), session.User.ID)
	if err != nil {
		return page{}, err
	}
	identities, err := h.backend.ListSocialIdentities(r.Context(), session.User.ID)
	if err != nil {
		return page{}, err
	}
	sources, err := h.backend.ListSocialSources(r.Context(), true)
	if err != nil {
		return page{}, err
	}
	samlLinks, err := h.backend.ListSAMLLinks(r.Context(), session.User.ID)
	if err != nil {
		return page{}, err
	}
	samlSources, err := h.backend.ListSAMLSources(r.Context(), true)
	if err != nil {
		return page{}, err
	}
	groups, err := h.backend.UserGroupNames(r.Context(), session.User.ID)
	if err != nil {
		return page{}, err
	}
	decisions, err := h.backend.UserAppAccess(r.Context(), session.User.ID)
	if err != nil {
		return page{}, err
	}
	var apps []domain.AccessDecision
	for _, decision := range decisions {
		if decision.Allowed {
			apps = append(apps, decision)
		}
	}
	token := ""
	if cookie, cookieErr := r.Cookie("nativesso_session"); cookieErr == nil {
		token = cookie.Value
	}
	sessions, err := h.backend.ListUserSessions(r.Context(), session.User.ID, token)
	if err != nil {
		return page{}, err
	}
	activity, err := h.backend.ListUserActivity(r.Context(), session.User.ID, 15)
	if err != nil {
		return page{}, err
	}
	emailReview, err := h.backend.UserEmailReview(r.Context(), session.User.ID)
	if err != nil {
		return page{}, err
	}
	adminHome := ""
	if home := h.adminLanding(r.Context(), session.User.ID); home != selfServicePath {
		adminHome = home
	}
	return page{Title: "My account", User: &session.User, DetailGroups: groups, UserAccess: apps, UserSessions: sessions, AuditEvents: activity, CSRF: session.CSRFToken, MFAStatus: status, Passkeys: passkeys, SocialIdentities: identities, SocialSources: sources, SAMLLinks: samlLinks, SAMLSources: samlSources, AdminHome: adminHome, EmailReview: emailReview, EmailDelivery: h.emailEnabled(r.Context())}, err
}

func (h *handler) renderAccountSecurityError(w http.ResponseWriter, r *http.Request, session domain.Session, problem string) {
	data, err := h.accountSecurityPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.Error = problem
	h.render(w, "account_security.html", data)
}
