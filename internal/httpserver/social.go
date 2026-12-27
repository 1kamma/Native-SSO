package httpserver

import (
	"errors"
	"fmt"
	"log/slog"
	"nativesso/internal/debugtrace"
	"net/http"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/socialoidc"
	"nativesso/internal/store"
)

const socialCookie = "nativesso_social_state"

var socialErrorMessages = map[string]string{
	"social_failed":   "Sign-in with that provider failed. Try again or use another method.",
	"social_unlinked": "No account is linked to that identity. Sign in another way, then link it from Account security.",
	"social_denied":   "That identity is not allowed to sign in here.",
	"social_disabled": "The linked account is disabled.",
}

// withSocial adds the sign-in buttons for active social sources.
func (h *handler) withSocial(r *http.Request, p page) page {
	if sources, err := h.backend.ListSocialSources(r.Context(), true); err == nil {
		p.SocialSources = sources
	}
	if sources, err := h.backend.ListSAMLSources(r.Context(), true); err == nil {
		p.SAMLSources = sources
	}
	return h.loginFilter(r, p)
}

// socialRedirectBase is the callback prefix; every source has its own redirect URI (base + source ID) so a code
// sent to the callback of one provider cannot be redeemed as another source's (mix-up attack, FE-2).
func (h *handler) socialRedirectBase() string { return h.config.Issuer + "/login/social/callback/" }

func (h *handler) socialRedirectURI(sourceID string) string { return h.socialRedirectBase() + sourceID }

// beginSocial starts the authorization-code flow. The state is also set in a
// cookie so the callback can prove it belongs to this browser.
func (h *handler) beginSocial(w http.ResponseWriter, r *http.Request, sourceID, linkUserID, next, failTo string) {
	src, err := h.backend.SocialSource(r.Context(), sourceID)
	if err != nil || !src.Active {
		http.NotFound(w, r)
		return
	}
	md, err := socialoidc.Discover(debugtrace.WithSource(r.Context(), src.ID), src.Issuer)
	if err != nil {
		slog.Error("social discovery failed", "source", src.Name, "error", err)
		http.Redirect(w, r, failTo, http.StatusSeeOther)
		return
	}
	state, nonce, verifier, err := h.backend.CreateSocialLoginState(r.Context(), src.ID, linkUserID, next)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.setCookie(w, socialCookie, state, 10*time.Minute, true)
	http.Redirect(w, r, socialoidc.AuthURL(md, src.ClientID, h.socialRedirectURI(src.ID), src.Scopes, state, nonce, socialoidc.Challenge(verifier)), http.StatusSeeOther)
}

func (h *handler) socialStart(w http.ResponseWriter, r *http.Request) {
	h.beginSocial(w, r, r.PathValue("id"), "", safeNext(r.URL.Query().Get("next")), "/login?error=social_failed")
}

func (h *handler) socialLink(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// Linking an outside identity is a permanent way to sign in as this user: ask for proof first.
	if err := h.verifyAccountSecurity(r, session, r.FormValue("verification")); err != nil {
		h.renderAccountSecurityError(w, r, session, "Your current password, authenticator code, or recent passkey sign-in is required to link an account.")
		return
	}
	h.beginSocial(w, r, r.FormValue("source_id"), session.User.ID, "", "/account/security")
}

func (h *handler) socialUnlink(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := h.backend.UnlinkSocialIdentity(r.Context(), session.User.ID, r.FormValue("source_id"), r.RemoteAddr); err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Account unlinked")
	http.Redirect(w, r, "/account/security", http.StatusSeeOther)
}

func (h *handler) socialCallback(w http.ResponseWriter, r *http.Request) {
	traceID := r.PathValue("id")
	validated := false
	debugtrace.Source(traceID, "Callback received", "from "+r.RemoteAddr, "Query parameters (the code is not shown)\n"+debugtrace.Indent(debugtrace.Form(r.URL.Query())))
	fail := func(code string, err error) {
		if err != nil {
			slog.Warn("social sign-in failed", "reason", code, "error", err)
		}
		reason := "the callback was refused before the provider was asked: the state or its cookie did not match, the provider reported an error, or there was no code"
		if validated && err == nil {
			reason = "the identity provider's response was valid, but this server's account rules refused it (see the Account decision event before this one)"
		}
		if err != nil {
			reason = err.Error()
		}
		debugtrace.Source(traceID, "Sign-in failed", code, "Reason: "+reason+"\n")
		h.setCookie(w, socialCookie, "", -time.Hour, true)
		http.Redirect(w, r, "/login?error="+code, http.StatusSeeOther)
	}
	state := r.URL.Query().Get("state")
	cookie, err := r.Cookie(socialCookie)
	if state == "" || err != nil || cookie.Value != state {
		fail("social_failed", nil)
		return
	}
	st, err := h.backend.ConsumeSocialLoginState(r.Context(), state)
	if err != nil {
		fail("social_failed", err)
		return
	}
	if st.SourceID != r.PathValue("id") {
		fail("social_failed", fmt.Errorf("callback for source %q carries the state of source %q", r.PathValue("id"), st.SourceID))
		return
	}
	if problem := r.URL.Query().Get("error"); problem != "" || r.URL.Query().Get("code") == "" {
		fail("social_failed", nil)
		return
	}
	src, err := h.backend.SocialSource(r.Context(), st.SourceID)
	if err != nil || !src.Active {
		fail("social_failed", err)
		return
	}
	md, err := socialoidc.Discover(debugtrace.WithSource(r.Context(), src.ID), src.Issuer)
	if err != nil {
		fail("social_failed", err)
		return
	}
	idToken, err := socialoidc.Exchange(debugtrace.WithSource(r.Context(), src.ID), md, src.ClientID, src.ClientSecret, r.URL.Query().Get("code"), h.socialRedirectURI(src.ID), st.CodeVerifier)
	if err != nil {
		fail("social_failed", err)
		return
	}
	claims, err := socialoidc.VerifyIDToken(debugtrace.WithSource(r.Context(), src.ID), md, idToken, src.ClientID, st.Nonce, time.Now())
	if err != nil {
		fail("social_failed", err)
		return
	}
	h.setCookie(w, socialCookie, "", -time.Hour, true)
	validated = true
	debugtrace.Source(traceID, "ID token verified", "subject "+claims.Subject, fmt.Sprintf("Claims from the provider\n  sub: %s\n  email: %s (verified: %v)\n  name: %s\n  preferred_username: %s\nAllowed email domains: %q, create accounts: %v\n", claims.Subject, claims.Email, claims.EmailVerified, claims.Name, claims.PreferredUsername, src.AllowedDomains, src.AllowCreate))

	if st.LinkUserID != "" {
		session, ok := currentSession(r)
		if !ok || session.User.ID != st.LinkUserID {
			http.Redirect(w, r, "/login?next=/account/security", http.StatusSeeOther)
			return
		}
		if err = h.backend.LinkSocialIdentity(r.Context(), session.User.ID, src, claims, r.RemoteAddr); err != nil {
			h.renderAccountSecurityError(w, r, session, err.Error())
			return
		}
		h.notify(r, session.User.ID, "An external sign-in identity was linked to your account.")
		http.Redirect(w, r, "/account/security", http.StatusSeeOther)
		return
	}
	user, err := h.backend.SocialSignIn(r.Context(), src, claims, r.RemoteAddr)
	if err == nil {
		debugtrace.Source(traceID, "Account decision", "signed in as "+user.Username, "The identity is linked to, or was just created as, the local account "+user.Username+"\n")
	} else {
		debugtrace.Source(traceID, "Account decision", "refused: "+err.Error(), "No account was signed in: "+err.Error()+"\n  (unlinked: no local account is linked to this identity and one cannot be created; denied: the email domain is not allowed; disabled: the account is disabled)\n")
	}
	switch {
	case err == nil:
	case err == store.ErrSocialUnlinked:
		fail("social_unlinked", nil)
		return
	case err == store.ErrSocialDenied:
		fail("social_denied", nil)
		return
	case err == store.ErrSocialDisabled:
		fail("social_disabled", nil)
		return
	default:
		h.internalError(w, err)
		return
	}
	h.finishLogin(w, r, user, st.Next, "social:"+src.ID, func(message string) {
		http.Redirect(w, r, "/login?error=social_failed", http.StatusSeeOther)
	})
}

func (h *handler) socialAdminData(r *http.Request, session domain.Session) (page, error) {
	sources, err := h.backend.ListSocialSources(r.Context(), false)
	return page{Title: "Social sources", User: &session.User, CSRF: session.CSRFToken, SocialSources: sources, Redirect: h.socialRedirectBase()}, err
}

func (h *handler) socialAdmin(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "social.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.socialAdminData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "social.html", data)
}

func (h *handler) socialAction(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session) error) {
	h.adminAction(w, r, "social.manage", "social.html", "/admin/social", msg, func(s domain.Session) (page, error) { return h.socialAdminData(r, s) }, run)
}

func (h *handler) socialCreate(w http.ResponseWriter, r *http.Request) {
	h.socialAction(w, r, "Social source created", func(s domain.Session) error {
		return h.backend.CreateSocialSource(r.Context(), s.User.ID, domain.SocialSource{Name: r.FormValue("name"), Issuer: r.FormValue("issuer"), ClientID: r.FormValue("client_id"), ClientSecret: r.FormValue("client_secret"), Scopes: r.FormValue("scopes"), AllowCreate: r.FormValue("allow_create") == "on", AllowedDomains: r.FormValue("allowed_domains")}, r.RemoteAddr)
	})
}

func (h *handler) socialStatus(w http.ResponseWriter, r *http.Request) {
	h.socialAction(w, r, "Social source updated", func(s domain.Session) error {
		return h.backend.SetSocialSourceActive(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("active") == "true", r.RemoteAddr)
	})
}

func (h *handler) socialDelete(w http.ResponseWriter, r *http.Request) {
	h.socialAction(w, r, "Social source deleted", func(s domain.Session) error {
		return h.backend.DeleteSocialSource(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
	})
}

func (h *handler) socialTest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	h.socialAction(w, r, "Connection test passed", func(s domain.Session) error {
		if !h.connectorAllow(s.User.ID) {
			return fmt.Errorf("too many connection tests; wait a moment")
		}
		if err := h.backend.TestSocialSource(r.Context(), r.FormValue("id")); err != nil {
			return errors.New(h.connectorFailure(r, start, "social.test", r.FormValue("id"), err))
		}
		return nil
	})
}
