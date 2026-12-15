package httpserver

import (
	"net/http"
	"strings"

	"nativesso/internal/domain"
	"nativesso/internal/mfa"
)

func (h *handler) accountSecurity(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r); if !ok { http.Redirect(w, r, "/login?next=/account/security", http.StatusSeeOther); return }
	data, err := h.accountSecurityPage(r, session); if err != nil { h.internalError(w, err); return }
	h.render(w, "account_security.html", data)
}

func (h *handler) beginTOTP(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r); if !ok || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	status, err := h.backend.MFAStatus(r.Context(), session.User.ID)
	if err != nil { h.internalError(w, err); return }
	if status.Enabled {
		if err = h.backend.VerifySecondFactor(r.Context(), session.User.ID, strings.TrimSpace(r.FormValue("current_code"))); err != nil { h.renderAccountSecurityError(w, r, session, "A current authenticator or recovery code is required to replace MFA."); return }
	}
	secret, err := h.backend.BeginTOTPEnrollment(r.Context(), session.User.ID, r.RemoteAddr)
	if err != nil { h.renderAccountSecurityError(w, r, session, err.Error()); return }
	data, err := h.accountSecurityPage(r, session); if err != nil { h.internalError(w, err); return }
	data.TOTPSecret = secret
	data.TOTPURI = mfa.ProvisioningURI("NativeSSO", session.User.Username, secret)
	h.render(w, "account_security.html", data)
}

func (h *handler) activateTOTP(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r); if !ok || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	codes, err := h.backend.ActivateTOTP(r.Context(), session.User.ID, strings.TrimSpace(r.FormValue("code")), r.RemoteAddr)
	if err != nil { h.renderAccountSecurityError(w, r, session, err.Error()); return }
	data, err := h.accountSecurityPage(r, session); if err != nil { h.internalError(w, err); return }
	data.RecoveryCodes = codes
	h.render(w, "account_security.html", data)
}

func (h *handler) disableMFA(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r); if !ok || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	if err := h.backend.DisableMFA(r.Context(), session.User.ID, strings.TrimSpace(r.FormValue("code")), r.RemoteAddr); err != nil { h.renderAccountSecurityError(w, r, session, err.Error()); return }
	http.Redirect(w, r, "/account/security", http.StatusSeeOther)
}

func (h *handler) accountSecurityPage(r *http.Request, session domain.Session) (page, error) {
	status, err := h.backend.MFAStatus(r.Context(), session.User.ID)
	if err != nil { return page{}, err }
	passkeys, err := h.backend.ListPasskeyCredentials(r.Context(), session.User.ID)
	if err != nil { return page{}, err }
	identities, err := h.backend.ListSocialIdentities(r.Context(), session.User.ID)
	if err != nil { return page{}, err }
	sources, err := h.backend.ListSocialSources(r.Context(), true)
	if err != nil { return page{}, err }
	samlLinks, err := h.backend.ListSAMLLinks(r.Context(), session.User.ID)
	if err != nil { return page{}, err }
	samlSources, err := h.backend.ListSAMLSources(r.Context(), true)
	adminHome := ""
	if home := h.adminLanding(r.Context(), session.User.ID); home != selfServicePath { adminHome = home }
	return page{Title: "Account security", User: &session.User, CSRF: session.CSRFToken, MFAStatus: status, Passkeys: passkeys, SocialIdentities: identities, SocialSources: sources, SAMLLinks: samlLinks, SAMLSources: samlSources, AdminHome: adminHome}, err
}

func (h *handler) renderAccountSecurityError(w http.ResponseWriter, r *http.Request, session domain.Session, problem string) {
	data, err := h.accountSecurityPage(r, session); if err != nil { h.internalError(w, err); return }; data.Error = problem; h.render(w, "account_security.html", data)
}
