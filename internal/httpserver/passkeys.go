package httpserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/passkey"
)

func (h *handler) beginPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := h.verifyAccountSecurity(r, session, r.FormValue("verification")); err != nil {
		http.Error(w, "Your current password, authenticator code, or recovery code was not accepted.", http.StatusForbidden)
		return
	}
	credentials, err := h.backend.ListPasskeyCredentials(r.Context(), session.User.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	excluded := make([]string, 0, len(credentials))
	for _, credential := range credentials {
		excluded = append(excluded, credential.ID)
	}
	challenge, err := h.backend.CreatePasskeyChallenge(r.Context(), session.User.ID, "registration", "", 5*time.Minute)
	if err != nil {
		h.internalError(w, err)
		return
	}
	_, rpID, err := passkey.RelyingParty(h.config.Issuer)
	if err != nil {
		h.internalError(w, err)
		return
	}
	writeJSONValue(w, http.StatusOK, passkey.RegistrationOptions(challenge, rpID, "NativeSSO", session.User.ID, session.User.Username, session.User.DisplayName, excluded))
}

func (h *handler) finishPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	raw := []byte(r.FormValue("credential"))
	challenge, err := passkey.RegistrationChallenge(raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	owner, _, err := h.backend.PasskeyChallenge(r.Context(), challenge, "registration")
	if err != nil || owner.ID != session.User.ID {
		http.Error(w, "passkey challenge expired", http.StatusBadRequest)
		return
	}
	origin, rpID, err := passkey.RelyingParty(h.config.Issuer)
	if err != nil {
		h.internalError(w, err)
		return
	}
	verified, err := passkey.VerifyRegistration(raw, challenge, origin, rpID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = "Passkey"
	}
	credential := domain.PasskeyCredential{ID: verified.ID, UserID: session.User.ID, Name: name, PublicKey: verified.PublicKey, Algorithm: verified.Algorithm, SignCount: verified.SignCount, Transports: strings.Join(verified.Transports, ","), AAGUID: verified.AAGUID}
	if err = h.backend.CreatePasskeyCredential(r.Context(), session.User.ID, credential, r.RemoteAddr); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.notify(r, session.User.ID, "A passkey was added to your account.")
	if err = h.backend.DeletePasskeyChallenge(r.Context(), challenge); err != nil {
		h.internalError(w, err)
		return
	}
	writeJSONValue(w, http.StatusOK, map[string]string{"redirect": "/account/security"})
}

func (h *handler) beginPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if !validDoubleSubmit(r, "nativesso_login_csrf") {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	next := safeNext(r.FormValue("next"))
	_, rpID, err := passkey.RelyingParty(h.config.Issuer)
	if err != nil {
		h.internalError(w, err)
		return
	}
	// Without a username the passkey identifies the user: the authenticator offers the passkeys it holds for this site.
	if strings.TrimSpace(r.FormValue("username")) == "" {
		challenge, err := h.backend.CreateDiscoverablePasskeyChallenge(r.Context(), next, 5*time.Minute)
		if err != nil {
			http.Error(w, "Passkey sign-in is unavailable right now.", http.StatusServiceUnavailable)
			return
		}
		writeJSONValue(w, http.StatusOK, passkey.AuthenticationOptions(challenge, rpID, nil))
		return
	}
	user, credentials, err := h.backend.PasskeyLoginUser(r.Context(), r.FormValue("username"))
	if err != nil {
		// Do not say whether the account exists or has passkeys: answer as for a real one, with a credential ID
		// that is stable for the name but belongs to nobody. The ceremony then simply fails on the device.
		decoy, decoyErr := newSignedToken()
		if decoyErr != nil {
			h.internalError(w, decoyErr)
			return
		}
		challenge, _, _ := strings.Cut(decoy, ".")
		writeJSONValue(w, http.StatusOK, passkey.AuthenticationOptions(challenge, rpID, []string{decoyCredentialID(r.FormValue("username"))}))
		return
	}
	allowed := make([]string, 0, len(credentials))
	for _, credential := range credentials {
		allowed = append(allowed, credential.ID)
	}
	challenge, err := h.backend.CreatePasskeyChallenge(r.Context(), user.ID, "authentication", next, 5*time.Minute)
	if err != nil {
		h.internalError(w, err)
		return
	}
	writeJSONValue(w, http.StatusOK, passkey.AuthenticationOptions(challenge, rpID, allowed))
}

func (h *handler) finishPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if !validDoubleSubmit(r, "nativesso_login_csrf") {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	assertion, err := passkey.ParseAssertion([]byte(r.FormValue("credential")))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	user, next, err := h.backend.PasskeyChallenge(r.Context(), assertion.Challenge, "authentication")
	discoverable := err != nil
	if discoverable {
		// A sign-in that named no user: the passkey and the user handle it returns say who is signing in.
		next, err = h.backend.VerifyDiscoverablePasskeyChallenge(r.Context(), assertion.Challenge)
		if err != nil {
			http.Error(w, "Passkey challenge expired.", http.StatusBadRequest)
			return
		}
	}
	credential, err := h.backend.PasskeyCredential(r.Context(), assertion.ID)
	if err != nil {
		http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
		return
	}
	if discoverable {
		if len(assertion.UserHandle) == 0 || string(assertion.UserHandle) != credential.UserID {
			http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
			return
		}
		user, err = h.backend.PasskeyUserByID(r.Context(), credential.UserID)
		if err != nil {
			http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
			return
		}
	} else if credential.UserID != user.ID {
		http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
		return
	}
	origin, rpID, err := passkey.RelyingParty(h.config.Issuer)
	if err != nil {
		h.internalError(w, err)
		return
	}
	count, err := passkey.VerifyAssertion(assertion, passkey.Credential{ID: credential.ID, PublicKey: credential.PublicKey, Algorithm: credential.Algorithm, SignCount: credential.SignCount}, assertion.Challenge, origin, rpID, user.ID)
	if err != nil {
		http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
		return
	}
	if err = h.backend.UpdatePasskeyUse(r.Context(), user.ID, credential.ID, count, r.RemoteAddr); err != nil {
		http.Error(w, "Passkey verification failed.", http.StatusBadRequest)
		return
	}
	if !discoverable {
		if err = h.backend.DeletePasskeyChallenge(r.Context(), assertion.Challenge); err != nil {
			http.Error(w, "Passkey challenge expired.", http.StatusBadRequest)
			return
		}
	} else if err = h.backend.UseDiscoverablePasskeyChallenge(r.Context(), assertion.Challenge); err != nil {
		// used up only now that the assertion is verified; a replay of the same assertion stops here
		http.Error(w, "Passkey challenge expired.", http.StatusBadRequest)
		return
	}
	token, _, err := h.backend.CreateAssuredSession(r.Context(), user.ID, h.sessionLifetime(r.Context()), r.RemoteAddr, "passkey")
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.startSession(w, r, token, h.sessionLifetime(r.Context()))
	if next == "" {
		next = h.adminLanding(r.Context(), user.ID)
	}
	writeJSONValue(w, http.StatusOK, map[string]string{"redirect": next})
}

func (h *handler) deletePasskey(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	err := h.verifyAccountSecurity(r, session, r.FormValue("verification"))
	if err != nil {
		h.renderAccountSecurityError(w, r, session, "Your current password, authenticator code, or recovery code was not accepted.")
		return
	}
	if err = h.backend.DeletePasskeyCredential(r.Context(), session.User.ID, r.FormValue("credential_id"), r.RemoteAddr); err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Passkey removed")
	http.Redirect(w, r, "/account/security", http.StatusSeeOther)
}

// recentMFA is how long a passkey or authenticator sign-in counts as proof for security changes.
const recentMFA = 10 * time.Minute

// verifyAccountSecurity asks for proof before a change that lets someone sign in as the user (a new factor, a
// linked identity, an API token) or that relaxes a requirement. What counts as proof depends on what the account
// protects itself with, and a password never stands in for a second factor:
//   - an enrolled authenticator: a current authenticator or recovery code;
//   - passkeys only: a passkey sign-in within the last few minutes;
//   - neither: the current password.
//
// Otherwise a phished password plus a borrowed session would be enough to add a permanent credential.
func (h *handler) verifyAccountSecurity(r *http.Request, session domain.Session, verification string) error {
	status, err := h.backend.MFAStatus(r.Context(), session.User.ID)
	if err != nil {
		return err
	}
	verification = strings.TrimSpace(verification)
	if status.Enabled {
		return h.secondFactor(r, session.User.ID, verification)
	}
	if status.Passkeys > 0 {
		if session.MFAAt != nil && time.Since(*session.MFAAt) <= recentMFA {
			return nil
		}
		return fmt.Errorf("sign in again with your passkey, then retry")
	}
	authenticated, err := h.backend.Authenticate(r.Context(), session.User.Username, verification)
	if err != nil {
		return err
	}
	if authenticated.ID != session.User.ID {
		return fmt.Errorf("identity mismatch")
	}
	return nil
}

func writeJSONValue(w http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}
