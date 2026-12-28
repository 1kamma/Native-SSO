package httpserver

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"nativesso/internal/debugtrace"
	"net/http"
	"sort"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/saml"
	"nativesso/internal/store"
)

const samlStateCookie = "nativesso_saml_state"

func (h *handler) spEntityID(id string) string { return h.config.Issuer + "/saml/sp/" + id }
func (h *handler) spACS(id string) string      { return h.config.Issuer + "/saml/sp/" + id + "/acs" }

// samlStateCookie binds the flow to the browser. The identity provider returns
// the user with a cross-site POST, which browsers send cookies for only when
// SameSite=None, so over HTTPS the cookie is None+Secure (over plain HTTP, for
// development, Lax is all that works and the binding is weaker).
func (h *handler) setSAMLStateCookie(w http.ResponseWriter, value string, lifetime time.Duration) {
	secure := strings.HasPrefix(h.config.Issuer, "https://")
	site := http.SameSiteLaxMode
	if secure {
		site = http.SameSiteNoneMode
	}
	http.SetCookie(w, &http.Cookie{Name: samlStateCookie, Value: value, Path: "/", MaxAge: int(lifetime.Seconds()), Expires: time.Now().Add(lifetime), Secure: secure, HttpOnly: true, SameSite: site})
}

func (h *handler) beginSAMLSource(w http.ResponseWriter, r *http.Request, sourceID, linkUserID, next, failTo string) {
	src, err := h.backend.SAMLSource(r.Context(), sourceID)
	if err != nil || !src.Active {
		http.NotFound(w, r)
		return
	}
	state, err := h.backend.CreateSAMLLoginState(r.Context(), src.ID, "pending", linkUserID, next)
	if err != nil {
		h.internalError(w, err)
		return
	}
	requestID, target, err := saml.BuildAuthnRequest(h.spEntityID(src.ID), h.spACS(src.ID), src.SSOURL, state, time.Now())
	if err != nil {
		h.internalError(w, err)
		return
	}
	if err = h.backend.SetSAMLLoginRequestID(r.Context(), state, requestID); err != nil {
		h.internalError(w, err)
		return
	}
	h.setSAMLStateCookie(w, state, 10*time.Minute)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (h *handler) samlSourceStart(w http.ResponseWriter, r *http.Request) {
	h.beginSAMLSource(w, r, r.PathValue("id"), "", safeNext(r.URL.Query().Get("next")), "/login?error=social_failed")
}

func (h *handler) samlSourceLink(w http.ResponseWriter, r *http.Request) {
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
	h.beginSAMLSource(w, r, r.FormValue("source_id"), session.User.ID, "", "/account/security")
}

func (h *handler) samlSourceUnlink(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := h.backend.UnlinkSAMLSourceIdentity(r.Context(), session.User.ID, r.FormValue("source_id"), r.RemoteAddr); err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Account unlinked")
	http.Redirect(w, r, "/account/security", http.StatusSeeOther)
}

func (h *handler) samlSPMetadata(w http.ResponseWriter, r *http.Request) {
	src, err := h.backend.SAMLSource(r.Context(), r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data, err := saml.SPMetadata(h.spEntityID(src.ID), h.spACS(src.ID))
	if err != nil {
		h.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(data)
}

func (h *handler) samlSPACS(w http.ResponseWriter, r *http.Request) {
	traceID := r.PathValue("id")
	validated := false
	fail := func(code string, err error) {
		if err != nil {
			slog.Warn("SAML source sign-in failed", "reason", code, "error", err)
		}
		reason := "the response was refused before it was validated: the RelayState or its cookie did not match, the login state was unknown or expired, or the source is disabled"
		if validated && err == nil {
			reason = "the identity provider's response was valid, but this server's account rules refused it (see the Account decision event before this one)"
		}
		if err != nil {
			reason = err.Error()
		}
		debugtrace.Source(traceID, "Sign-in failed", code, "Reason: "+reason+"\n")
		h.setSAMLStateCookie(w, "", -time.Hour)
		http.Redirect(w, r, "/login?error="+code, http.StatusSeeOther)
	}
	if err := r.ParseForm(); err != nil {
		fail("social_failed", err)
		return
	}
	debugtrace.Source(traceID, "Response received", "from "+r.RemoteAddr, fmt.Sprintf("POST to the assertion consumer URL\n  SAMLResponse: %d characters\n  RelayState: %q\n(the decoded response is in the SAML message log while it is recording)\n", len(r.FormValue("SAMLResponse")), r.FormValue("RelayState")))
	state := r.FormValue("RelayState")
	cookie, err := r.Cookie(samlStateCookie)
	if state == "" || err != nil || cookie.Value != state {
		fail("social_failed", nil)
		return
	}
	st, err := h.backend.ConsumeSAMLLoginState(r.Context(), state)
	if err != nil || st.SourceID != r.PathValue("id") {
		fail("social_failed", err)
		return
	}
	src, err := h.backend.SAMLSource(r.Context(), st.SourceID)
	if err != nil || !src.Active {
		fail("social_failed", err)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(r.FormValue("SAMLResponse"))
	if err != nil || len(raw) > 1<<20 {
		fail("social_failed", err)
		return
	}
	cert, err := saml.ParseCertificate(src.IdPCertPEM)
	if err != nil {
		fail("social_failed", err)
		return
	}
	result, err := saml.ParseResponse(raw, saml.ResponseExpect{IdPEntityID: src.IdPEntityID, SPEntityID: h.spEntityID(src.ID), ACSURL: h.spACS(src.ID), InResponseTo: st.RequestID, Cert: cert, Now: time.Now()})
	if err != nil {
		fail("social_failed", err)
		return
	}
	h.setSAMLStateCookie(w, "", -time.Hour)
	validated = true
	if debugtrace.Active(debugtrace.CategorySource, traceID) {
		var d strings.Builder
		fmt.Fprintf(&d, "The response passed every check\n  signature: valid for the certificate configured for this source\n  issuer: %s\n  audience: %s\n  destination: %s\n  InResponseTo: %s\n  within its validity window\nNameID: %s\nSessionIndex: %s\nAttributes\n", src.IdPEntityID, h.spEntityID(src.ID), h.spACS(src.ID), st.RequestID, result.NameID, result.SessionIndex)
		names := make([]string, 0, len(result.Attributes))
		for name := range result.Attributes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintf(&d, "  %s: %s\n", name, strings.Join(result.Attributes[name], " | "))
		}
		fmt.Fprintf(&d, "Mapped by this source: username %q, email %q, display name %q; allowed email domains %q; create accounts %v\n", src.UsernameAttr, src.EmailAttr, src.DisplayAttr, src.AllowedDomains, src.AllowCreate)
		debugtrace.Source(traceID, "Response validated", "NameID "+result.NameID, d.String())
	}

	if st.LinkUserID != "" {
		session, ok := currentSession(r)
		if !ok || session.User.ID != st.LinkUserID {
			http.Redirect(w, r, "/login?next=/account/security", http.StatusSeeOther)
			return
		}
		if err = h.backend.LinkSAMLSourceIdentity(r.Context(), session.User.ID, src, result, r.RemoteAddr); err != nil {
			h.renderAccountSecurityError(w, r, session, err.Error())
			return
		}
		h.notify(r, session.User.ID, "An external sign-in identity was linked to your account.")
		http.Redirect(w, r, "/account/security", http.StatusSeeOther)
		return
	}
	user, err := h.backend.SAMLSourceSignIn(r.Context(), src, result, r.RemoteAddr)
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
	h.finishLogin(w, r, user, st.Next, "saml:"+src.ID, func(string) { http.Redirect(w, r, "/login?error=social_failed", http.StatusSeeOther) })
}

func (h *handler) samlSourcesData(r *http.Request, session domain.Session) (page, error) {
	sources, err := h.backend.ListSAMLSources(r.Context(), false)
	return page{Title: "SAML sources", User: &session.User, CSRF: session.CSRFToken, SAMLSources: sources, SPInfo: []string{"Entity ID: " + h.config.Issuer + "/saml/sp/<source id>", "ACS URL (HTTP-POST): " + h.config.Issuer + "/saml/sp/<source id>/acs"}}, err
}

func (h *handler) samlSourcesAdmin(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "social.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.samlSourcesData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "saml_sources.html", data)
}

func (h *handler) samlSourceAction(w http.ResponseWriter, r *http.Request, msg string, run func(s domain.Session) error) {
	h.adminAction(w, r, "social.manage", "saml_sources.html", "/admin/saml/sources", msg, func(s domain.Session) (page, error) { return h.samlSourcesData(r, s) }, run)
}

func (h *handler) samlSourceCreate(w http.ResponseWriter, r *http.Request) {
	h.samlSourceAction(w, r, "SAML source created", func(s domain.Session) error {
		return h.backend.CreateSAMLSource(r.Context(), s.User.ID, domain.SAMLSource{Name: r.FormValue("name"), IdPEntityID: r.FormValue("idp_entity_id"), SSOURL: r.FormValue("sso_url"), IdPCertPEM: r.FormValue("idp_cert"), UsernameAttr: r.FormValue("username_attr"), EmailAttr: r.FormValue("email_attr"), DisplayAttr: r.FormValue("display_attr"), AllowCreate: r.FormValue("allow_create") == "on", AllowedDomains: r.FormValue("allowed_domains"), EmailTrusted: r.FormValue("email_trusted") == "on", EmailVerifiedTrusted: r.FormValue("email_verified_trusted") == "on"}, r.RemoteAddr)
	})
}

func (h *handler) samlSourceStatus(w http.ResponseWriter, r *http.Request) {
	h.samlSourceAction(w, r, "SAML source updated", func(s domain.Session) error {
		return h.backend.SetSAMLSourceActive(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("active") == "true", r.RemoteAddr)
	})
}

func (h *handler) samlSourceEmailTrust(w http.ResponseWriter, r *http.Request) {
	h.samlSourceAction(w, r, "SAML source updated", func(s domain.Session) error {
		return h.backend.SetSAMLSourceEmailTrusted(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("email_trusted") == "true", r.RemoteAddr)
	})
}

func (h *handler) samlSourceEmailVerifiedTrust(w http.ResponseWriter, r *http.Request) {
	h.samlSourceAction(w, r, "SAML source updated", func(s domain.Session) error {
		return h.backend.SetSAMLSourceEmailVerifiedTrusted(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("email_verified_trusted") == "true", r.RemoteAddr)
	})
}

func (h *handler) samlSourceDelete(w http.ResponseWriter, r *http.Request) {
	h.samlSourceAction(w, r, "SAML source deleted", func(s domain.Session) error {
		return h.backend.DeleteSAMLSource(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
	})
}
