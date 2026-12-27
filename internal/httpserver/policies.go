package httpserver

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/passkey"
	"nativesso/internal/store"
)

func (h *handler) enforceAuthenticationPolicies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		policyContext := ""
		// Personal API tokens carry the user's administrative permissions, so minting one is held to the admin policy too.
		if strings.HasPrefix(r.URL.Path, "/admin") || strings.HasPrefix(r.URL.Path, "/account/api") {
			policyContext = "admin"
		} else if r.URL.Path == "/oauth2/authorize" {
			policyContext = "oidc"
		}
		if policyContext == "" {
			next.ServeHTTP(w, r)
			return
		}
		session, ok := currentSession(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		decision, err := h.backend.EvaluateAuthenticationPolicy(r.Context(), session.User.ID, policyContext)
		if err != nil {
			h.internalError(w, err)
			return
		}
		if !decision.RequireMFA || sessionMFAFresh(session, decision.MaxAgeMinutes) {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Fresh multifactor authentication is required. Reload the page and complete step-up authentication.", http.StatusPreconditionRequired)
			return
		}
		nextPath := safeNext(r.URL.RequestURI())
		http.Redirect(w, r, "/step-up?next="+url.QueryEscape(nextPath), http.StatusSeeOther)
	})
}

func sessionMFAFresh(session domain.Session, maxAgeMinutes int) bool {
	if session.MFAAt == nil || maxAgeMinutes < 1 {
		return false
	}
	age := time.Since(session.MFAAt.UTC())
	return age >= 0 && age <= time.Duration(maxAgeMinutes)*time.Minute
}

func (h *handler) authenticationPolicies(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "policies.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	policies, err := h.backend.ListAuthenticationPolicies(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "policies.html", page{Title: "Authentication policies", User: &session.User, CSRF: session.CSRFToken, Policies: policies})
}

func (h *handler) createAuthenticationPolicy(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "policies.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	priority, priorityErr := strconv.Atoi(r.FormValue("priority"))
	maxAge, maxAgeErr := strconv.Atoi(r.FormValue("max_age_minutes"))
	if priorityErr != nil || maxAgeErr != nil {
		h.renderPolicyError(w, r, session, "Priority and maximum age must be numbers.")
		return
	}
	policy := domain.AuthenticationPolicy{Name: strings.TrimSpace(r.FormValue("name")), Priority: priority, Context: r.FormValue("context"), SubjectKind: r.FormValue("subject_kind"), SubjectValue: r.FormValue("subject_value"), Requirement: "mfa", MaxAgeMinutes: maxAge}
	if _, err = h.backend.CreateAuthenticationPolicy(r.Context(), session.User.ID, policy, r.RemoteAddr); err != nil {
		h.renderPolicyError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Policy created")
	http.Redirect(w, r, "/admin/policies", http.StatusSeeOther)
}

func (h *handler) setAuthenticationPolicyStatus(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "policies.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err = h.backend.SetAuthenticationPolicyActive(r.Context(), session.User.ID, r.FormValue("policy_id"), r.FormValue("active") == "true", r.RemoteAddr); err != nil {
		h.renderPolicyError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Policy updated")
	http.Redirect(w, r, "/admin/policies", http.StatusSeeOther)
}

func (h *handler) renderPolicyError(w http.ResponseWriter, r *http.Request, session domain.Session, problem string) {
	policies, _ := h.backend.ListAuthenticationPolicies(r.Context())
	h.render(w, "policies.html", page{Title: "Authentication policies", User: &session.User, CSRF: session.CSRFToken, Policies: policies, Error: problem})
}

func (h *handler) stepUpGet(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(safeNext(r.URL.Query().Get("next"))), http.StatusSeeOther)
		return
	}
	status, err := h.backend.MFAStatus(r.Context(), session.User.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	require := r.URL.Query().Get("require")
	if require != domain.AuthMFA && require != domain.AuthPasskey {
		require = ""
	}
	h.render(w, "step_up.html", page{Title: "Confirm your identity", User: &session.User, CSRF: session.CSRFToken, MFAStatus: status, Next: safeNext(r.URL.Query().Get("next")), Require: require})
}

func (h *handler) stepUpTOTP(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	next := safeNext(r.FormValue("next"))
	if err := h.secondFactor(r, session.User.ID, strings.TrimSpace(r.FormValue("code"))); err != nil {
		h.renderStepUpError(w, r, session, next, "Invalid authenticator or recovery code.")
		return
	}
	token, ok := sessionCookie(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := h.backend.MarkSessionMFA(r.Context(), token, "totp", r.RemoteAddr); err != nil {
		h.internalError(w, err)
		return
	}
	if !h.rotateSessionCookie(w, r, token) {
		return
	}
	if next == "" {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (h *handler) beginStepUpPasskey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	credentials, err := h.backend.ListPasskeyCredentials(r.Context(), session.User.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if len(credentials) == 0 {
		http.Error(w, "No passkey is enrolled for this account.", http.StatusBadRequest)
		return
	}
	allowed := make([]string, 0, len(credentials))
	for _, credential := range credentials {
		allowed = append(allowed, credential.ID)
	}
	next := safeNext(r.FormValue("next"))
	challenge, err := h.backend.CreatePasskeyChallenge(r.Context(), session.User.ID, store.CeremonyStepUp, next, 5*time.Minute)
	if err != nil {
		h.internalError(w, err)
		return
	}
	_, rpID, err := passkey.RelyingParty(h.config.Issuer)
	if err != nil {
		h.internalError(w, err)
		return
	}
	writeJSONValue(w, http.StatusOK, passkey.AuthenticationOptions(challenge, rpID, allowed))
}

func (h *handler) finishStepUpPasskey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	assertion, err := passkey.ParseAssertion([]byte(r.FormValue("credential")))
	if err != nil {
		http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
		return
	}
	owner, next, err := h.backend.PasskeyChallenge(r.Context(), assertion.Challenge, store.CeremonyStepUp)
	if err != nil || owner.ID != session.User.ID {
		http.Error(w, "Passkey challenge expired.", http.StatusBadRequest)
		return
	}
	credential, err := h.backend.PasskeyCredential(r.Context(), assertion.ID)
	if err != nil || credential.UserID != session.User.ID {
		http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
		return
	}
	origin, rpID, err := passkey.RelyingParty(h.config.Issuer)
	if err != nil {
		h.internalError(w, err)
		return
	}
	count, err := passkey.VerifyAssertion(assertion, passkey.Credential{ID: credential.ID, PublicKey: credential.PublicKey, Algorithm: credential.Algorithm, SignCount: credential.SignCount}, assertion.Challenge, origin, rpID, session.User.ID)
	if err != nil {
		http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
		return
	}
	if err = h.backend.UpdatePasskeyUse(r.Context(), session.User.ID, credential.ID, count, r.RemoteAddr); err != nil {
		http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
		return
	}
	if err = h.backend.DeletePasskeyChallenge(r.Context(), assertion.Challenge); err != nil {
		http.Error(w, "Passkey challenge expired.", http.StatusBadRequest)
		return
	}
	token, ok := sessionCookie(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err = h.backend.MarkSessionMFA(r.Context(), token, "passkey", r.RemoteAddr); err != nil {
		h.internalError(w, err)
		return
	}
	if !h.rotateSessionCookie(w, r, token) {
		return
	}
	if next == "" {
		next = "/"
	}
	writeJSONValue(w, http.StatusOK, map[string]string{"redirect": next})
}

// rotateSessionCookie replaces the session's token and CSRF token after its assurance was raised and sets the new
// cookie. It reports false after answering an error.
func (h *handler) rotateSessionCookie(w http.ResponseWriter, r *http.Request, token string) bool {
	newToken, _, err := h.backend.RotateSession(r.Context(), token)
	if err != nil {
		h.internalError(w, err)
		return false
	}
	h.setCookie(w, "nativesso_session", newToken, h.sessionLifetime(r.Context()), true)
	return true
}

func (h *handler) renderStepUpError(w http.ResponseWriter, r *http.Request, session domain.Session, next, problem string) {
	status, _ := h.backend.MFAStatus(r.Context(), session.User.ID)
	h.render(w, "step_up.html", page{Title: "Confirm your identity", User: &session.User, CSRF: session.CSRFToken, MFAStatus: status, Next: next, Error: problem})
}
func sessionCookie(r *http.Request) (string, bool) {
	cookie, err := r.Cookie("nativesso_session")
	if err != nil {
		return "", false
	}
	return cookie.Value, true
}

// endpointChangeFreshness is how recent a sign-in or step-up must be to change where an application sends tokens.
const endpointChangeFreshness = 5 * time.Minute

// sessionFreshForChanges reports whether the session signed in, or completed step-up, within the last few minutes.
func sessionFreshForChanges(session domain.Session) bool {
	recent := func(t time.Time) bool {
		age := time.Since(t.UTC())
		return !t.IsZero() && age >= 0 && age <= endpointChangeFreshness
	}
	if session.MFAAt != nil && recent(*session.MFAAt) {
		return true
	}
	return recent(session.AuthenticatedAt)
}

// endpointProtection sets an application's protection level (FE-13). Changing it must itself pass the level the
// application has now, so it cannot be lowered just before the change it was meant to stop.
func (h *handler) endpointProtection(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "applications.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	kind, id := r.FormValue("kind"), r.FormValue("id")
	if err = h.backend.SetEndpointProtection(r.Context(), session.User.ID, kind, id, r.FormValue("level"), r.RemoteAddr); err != nil {
		data, pageErr := h.applicationsData(r, session)
		if pageErr != nil {
			h.internalError(w, pageErr)
			return
		}
		data.Error = err.Error()
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "applications.html", data)
		return
	}
	h.flash(w, "Protection level saved")
	http.Redirect(w, r, "/admin/applications", http.StatusSeeOther)
}
