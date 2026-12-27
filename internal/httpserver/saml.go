package httpserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/saml"
)

// verifySAMLRequest enforces request signatures for providers that registered a
// certificate: a redirect-binding signature in the query, or an enveloped XML
// signature (HTTP-POST binding). Providers without a certificate are not checked.
func (h *handler) verifySAMLRequest(r *http.Request, sp domain.SAMLServiceProvider, requestXML []byte) error {
	if sp.SigningCertPEM == "" {
		return nil
	}
	cert, err := saml.ParseCertificate(sp.SigningCertPEM)
	if err != nil {
		return err
	}
	if r.Method == http.MethodGet && strings.Contains(r.URL.RawQuery, "Signature=") {
		// The signature covers SAMLResponse when that parameter is present, so a query carrying both
		// messages would let a signed response vouch for an unsigned request.
		params, perr := saml.RedirectParams(r.URL.RawQuery)
		if perr != nil {
			return perr
		}
		if _, both := params["SAMLResponse"]; both {
			return fmt.Errorf("a request must not carry a SAMLResponse")
		}
		return saml.VerifyRedirectSignature(r.URL.RawQuery, cert)
	}
	return saml.VerifyEnvelopedSignature(requestXML, cert)
}

// samlMessage returns the SAML message and RelayState of a request. A redirect-binding (GET) message comes only
// from the strictly parsed query, the very text the signature was checked over; a POST message only from the
// body. r.FormValue would merge the two and, with an encoded or repeated parameter name, hand back a different
// copy from the one that was verified.
func samlMessage(r *http.Request, name string) (message, relay string, err error) {
	if r.Method == http.MethodPost {
		if err = r.ParseForm(); err != nil {
			return "", "", err
		}
		return r.PostFormValue(name), r.PostFormValue("RelayState"), nil
	}
	params, err := saml.RedirectParams(r.URL.RawQuery)
	if err != nil {
		return "", "", err
	}
	return params[name], params["RelayState"], nil
}

// samlSLO handles a service provider's LogoutRequest: it ends the user's
// NativeSSO session and answers with a signed LogoutResponse. It does not yet
// notify the user's other service providers.
func (h *handler) samlSLO(w http.ResponseWriter, r *http.Request) {
	if !h.samlEnabled(w, r) {
		return
	}
	encodedRequest, relayState, formErr := samlMessage(r, "SAMLRequest")
	if formErr != nil {
		http.Error(w, "invalid request: "+formErr.Error(), http.StatusBadRequest)
		return
	}
	if len(relayState) > 512 {
		http.Error(w, "RelayState is too long", http.StatusBadRequest)
		return
	}
	req, requestXML, err := saml.DecodeLogoutRequest(encodedRequest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sp, err := h.backend.SAMLServiceProviderByEntityID(r.Context(), req.Issuer)
	if err != nil || sp.SLOURL == "" {
		http.Error(w, "unknown service provider or no single logout URL registered", http.StatusBadRequest)
		return
	}
	if err = h.verifySAMLRequest(r, sp, requestXML); err != nil {
		http.Error(w, "request signature: "+err.Error(), http.StatusBadRequest)
		return
	}
	if sp.SigningCertPEM != "" {
		if err = checkSignedSAMLRequest(req.IssueInstant, req.Destination, h.config.Issuer+"/saml/slo", time.Now(), true); err != nil {
			http.Error(w, "request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if !req.NotOnOrAfter.IsZero() && time.Now().After(req.NotOnOrAfter.Add(samlClockSkew)) {
			http.Error(w, "request: it has expired (NotOnOrAfter)", http.StatusBadRequest)
			return
		}
		if !h.samlIDs.consume("slo|"+sp.EntityID+"|"+req.ID, time.Now()) {
			http.Error(w, "request: this LogoutRequest was already used", http.StatusBadRequest)
			return
		}
	}
	success := true
	signed := sp.SigningCertPEM != ""
	if !signed {
		// Nothing proves an unsigned LogoutRequest came from the service provider; any page could send the browser here.
		success = false
		_ = h.backend.Audit(r.Context(), "", "saml.logout_unsigned_refused", r.RemoteAddr, map[string]any{"sp": sp.EntityID})
	}
	if session, ok := currentSession(r); ok && signed {
		if req.NameID == session.User.Email || req.NameID == session.User.ID {
			if cookie, cookieErr := r.Cookie("nativesso_session"); cookieErr == nil {
				_ = h.backend.DeleteSession(r.Context(), cookie.Value)
			}
			h.setCookie(w, "nativesso_session", "", -time.Hour, true)
			_ = h.backend.Audit(r.Context(), session.User.ID, "saml.logout", r.RemoteAddr, map[string]any{"sp": sp.EntityID})
		} else {
			success = false
		} // a different user's session: refuse rather than log the wrong person out
	}
	identity, err := h.backend.SAMLIdentity(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	target, err := identity.LogoutResponseURL(h.config.Issuer+"/saml/metadata", sp.SLOURL, req.ID, relayState, success, time.Now())
	if err != nil {
		h.internalError(w, err)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (h *handler) samlSecurity(w http.ResponseWriter, r *http.Request) {
	h.samlSPAction(w, r, "Security settings saved", func(s domain.Session) error {
		return h.backend.SetSAMLServiceProviderSecurity(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("slo_url"), r.FormValue("signing_cert"), r.RemoteAddr)
	})
}

// samlEmailPolicy switches "release only verified email" for a provider.
func (h *handler) samlEmailPolicy(w http.ResponseWriter, r *http.Request) {
	h.samlSPAction(w, r, "Email release setting saved", func(s domain.Session) error {
		return h.backend.SetSAMLServiceProviderVerifiedEmailOnly(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("verified_only") == "true", r.RemoteAddr)
	})
}

// samlUpdate edits a provider's name, entity ID, ACS URLs and NameID format.
func (h *handler) samlUpdate(w http.ResponseWriter, r *http.Request) {
	h.samlSPAction(w, r, "SAML application updated", func(s domain.Session) error {
		return h.backend.UpdateSAMLServiceProvider(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("entity_id"), r.FormValue("name"), strings.Fields(r.FormValue("acs_urls")), r.FormValue("name_id_format"), r.RemoteAddr)
	})
}

// samlAttributes adds, replaces or removes an attribute released to a provider.
func (h *handler) samlAttributes(w http.ResponseWriter, r *http.Request) {
	h.samlSPAction(w, r, "Attribute mapping saved", func(s domain.Session) error {
		if r.FormValue("action") == "delete" {
			return h.backend.DeleteSAMLAttributeMapping(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("attribute"), r.RemoteAddr)
		}
		return h.backend.SetSAMLAttributeMapping(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("attribute"), r.FormValue("source"), r.FormValue("value"), r.RemoteAddr)
	})
}

// samlSPAction runs a change to one service provider. Providers are managed on
// the Applications page, so the result is shown there.
func (h *handler) samlSPAction(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session) error) {
	h.samlSPActionTo(w, r, msg, run, func() string { return "/admin/applications#saml-" + url.PathEscape(r.FormValue("id")) })
}

func (h *handler) samlSPActionTo(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session) error, next func() string) {
	session, allowed, err := h.permission(r, "applications.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err = run(session); err != nil {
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
	if msg != "" {
		h.flash(w, msg)
	}
	http.Redirect(w, r, next(), http.StatusSeeOther)
}

// samlIdPDetails adds the identity provider's addresses and signing
// certificate, which every service provider is configured with.
func (h *handler) samlIdPDetails(ctx context.Context, data *page) {
	data.MetadataURL, data.SAMLEnabled = h.config.Issuer+"/saml/metadata", h.config.SAMLEnabled
	// The signing certificate is public (it is in the metadata); show it for providers that want it pasted.
	if identity, idErr := h.backend.SAMLIdentity(ctx); idErr == nil && len(identity.CertDER) > 0 {
		data.SAMLCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.CertDER}))
		sum := sha256.Sum256(identity.CertDER)
		parts := make([]string, len(sum))
		for i, b := range sum {
			parts[i] = fmt.Sprintf("%02X", b)
		}
		data.SAMLCertSHA256 = strings.Join(parts, ":")
	}
}

type samlPost struct{ ACS, Response, RelayState string }

func (h *handler) samlEnabled(w http.ResponseWriter, r *http.Request) bool {
	if h.config.SAMLEnabled {
		return true
	}
	http.NotFound(w, r)
	return false
}

func (h *handler) samlPostJS(w http.ResponseWriter, r *http.Request) {
	data, err := assets.ReadFile("static/saml-post.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write(data)
}

func (h *handler) samlMetadata(w http.ResponseWriter, r *http.Request) {
	if !h.samlEnabled(w, r) {
		return
	}
	identity, err := h.backend.SAMLIdentity(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	extra, err := h.backend.SAMLExtraCerts(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	data, err := identity.Metadata(h.config.Issuer+"/saml/metadata", h.config.Issuer+"/saml/sso", h.config.Issuer+"/saml/slo", extra...)
	if err != nil {
		h.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(data)
}

// samlSSO handles AuthnRequests from both the HTTP-Redirect and HTTP-POST bindings.
func (h *handler) samlSSO(w http.ResponseWriter, r *http.Request) {
	if !h.samlEnabled(w, r) {
		return
	}
	encoded, relay, formErr := samlMessage(r, "SAMLRequest")
	if formErr != nil {
		http.Error(w, "invalid request: "+formErr.Error(), http.StatusBadRequest)
		return
	}
	if encoded == "" || len(relay) > 512 {
		http.Error(w, "SAMLRequest is required", http.StatusBadRequest)
		return
	}
	req, requestXML, err := saml.DecodeAuthnRequestXML(encoded)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Only registered, active providers get assertions, and only at their registered ACS.
	sp, err := h.backend.SAMLServiceProviderByEntityID(r.Context(), req.Issuer)
	if err != nil {
		// Say which Issuer was received: it is the value to register as the Entity ID, and the usual reason for this
		// error is that the registered one differs from it by a port, a trailing slash or the case.
		http.Error(w, "unknown or disabled service provider; the Issuer received was "+strconv.Quote(clean(req.Issuer, 300))+": register an enabled SAML application with exactly this Entity ID", http.StatusBadRequest)
		return
	}
	if err = h.verifySAMLRequest(r, sp, requestXML); err != nil {
		http.Error(w, "request signature: "+err.Error(), http.StatusBadRequest)
		return
	}
	if sp.SigningCertPEM != "" {
		// A signed request is only as good as it is fresh: without this check one captured request would work forever.
		now := time.Now()
		// Back from the sign-in page with the same request? Only this browser, which was given a signed marker when
		// the request was first accepted, counts as returning; a captured request presented elsewhere must be fresh.
		returning := false
		if c, cerr := r.Cookie(samlStartCookie); cerr == nil {
			returning = validSAMLStartToken(c.Value, sp.EntityID, req.ID, now, samlLoginWindow)
		}
		if err = checkSignedSAMLRequest(req.IssueInstant, req.Destination, h.config.Issuer+"/saml/sso", now, !returning); err != nil {
			http.Error(w, "request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if !returning {
			h.setCookie(w, samlStartCookie, newSAMLStartToken(sp.EntityID, req.ID, now), samlLoginWindow, true)
		}
	}
	// The response goes to the ACS URL the request names, if it is registered, or to the default one.
	// A request that names no ACS URL gets the first registered one that is not a pattern.
	acsURL := ""
	for _, u := range sp.ACSURLs {
		if !strings.Contains(u, "*") {
			acsURL = u
			break
		}
	}
	if req.ACSURL == "" && acsURL == "" {
		http.Error(w, "the request names no AssertionConsumerServiceURL, and this service provider has only wildcard ACS URLs", http.StatusBadRequest)
		return
	}
	if req.ACSURL != "" {
		if !acsRegistered(sp.ACSURLs, req.ACSURL) {
			slog.Warn("SAML request names an unregistered ACS URL", "sp", sp.EntityID, "requested", req.ACSURL, "registered", sp.ACSURLs)
			http.Error(w, "AssertionConsumerServiceURL does not match the registration.\n\nThe service provider "+sp.EntityID+" asked for:\n  "+req.ACSURL+"\nRegistered ACS URLs:\n  "+strings.Join(sp.ACSURLs, "\n  ")+"\n\nAdd the requested URL to the application's ACS URLs, or correct it in the service provider.", http.StatusBadRequest)
			return
		}
		acsURL = req.ACSURL
	}
	// keep the query exactly as received so a redirect-binding signature still verifies after sign-in
	next := "/saml/sso?" + r.URL.RawQuery
	if r.Method == http.MethodPost {
		next = "/saml/sso?" + url.Values{"SAMLRequest": {encoded}, "RelayState": {relay}}.Encode()
	}
	session, ok := currentSession(r)
	// ForceAuthn is satisfied by a sign-in from the last minute, which also ends the redirect loop after re-login.
	if ok && req.ForceAuthn && time.Since(session.AuthenticatedAt) > time.Minute {
		if req.IsPassive {
			http.Error(w, "re-authentication required", http.StatusForbidden)
			return
		}
		// The current session stays until a fresh sign-in replaces it (see startSession): a GET must not sign anyone out.
		ok = false
	}
	if !ok {
		if req.IsPassive {
			http.Error(w, "authentication required", http.StatusForbidden)
			return
		}
		http.Redirect(w, r, h.loginURL(r.Context(), next, domain.AppSAML, sp.ID), http.StatusSeeOther)
		return
	}
	if !h.enforceAppAccess(w, r, session, domain.AppSAML, sp.ID, next, !req.IsPassive, func(_, message string) { http.Error(w, message, http.StatusForbidden) }) {
		return
	}
	identity, err := h.backend.SAMLIdentity(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	groups, err := h.backend.UserGroupNames(r.Context(), session.User.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	user := session.User
	var directory []domain.DirectoryAttribute
	for _, m := range sp.Attributes {
		if strings.HasPrefix(m.Source, "ldap_") {
			if directory, err = h.backend.UserDirectoryAttributes(r.Context(), user.ID); err != nil {
				h.internalError(w, err)
				return
			}
			break
		}
	}
	attrs, order, emailWithheld := samlReleasedAttributes(sp, user, groups, directory)
	nameID, format := user.ID, saml.NameIDPersistent
	if sp.NameIDFormat == "email" && !emailWithheld {
		if user.Email == "" {
			http.Error(w, "this account has no email address, which this service provider requires", http.StatusForbidden)
			return
		}
		nameID, format = user.Email, saml.NameIDEmail
	}
	// Only now (an assertion is about to be issued) is the request used up: the sign-in redirect legitimately
	// presents the same signed request twice, before and after the user signs in.
	if sp.SigningCertPEM != "" && !h.samlIDs.consume("sso|"+sp.EntityID+"|"+req.ID, time.Now()) {
		http.Error(w, "this AuthnRequest was already used; start the sign-in again from the application", http.StatusBadRequest)
		return
	}
	index := make([]byte, 16)
	_, _ = rand.Read(index)
	response, err := identity.SignedResponse(saml.Assertion{
		Issuer: h.config.Issuer + "/saml/metadata", Audience: sp.EntityID, Recipient: acsURL, InResponseTo: req.ID,
		NameID: nameID, NameIDFormat: format, SessionIndex: "_" + hex.EncodeToString(index), AuthnInstant: session.AuthenticatedAt,
		Attributes: attrs, AttributeOrder: order,
	}, time.Now())
	if err != nil {
		h.internalError(w, err)
		return
	}
	_ = h.backend.Audit(r.Context(), user.ID, "saml.assertion_issued", r.RemoteAddr, map[string]any{"sp": sp.EntityID})
	h.recordSAMLOut(r.Context(), acsURL, relay, response, "Posted to the service provider by the browser")
	acs, _ := url.Parse(acsURL)
	// The page must be allowed to post to the SP; every other page keeps form-action 'self'.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; form-action "+acs.Scheme+"://"+acs.Host+"; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, "saml_post.html", page{Title: "Signing you in", SAMLPost: &samlPost{ACS: acsURL, Response: base64.StdEncoding.EncodeToString(response), RelayState: relay}})
}

func (h *handler) samlAdminPage(r *http.Request, session domain.Session) (page, error) {
	providers, err := h.backend.ListSAMLServiceProviders(r.Context())
	if err != nil {
		return page{}, err
	}
	staged, err := h.backend.SAMLKeyStatus(r.Context())
	if err != nil {
		return page{}, err
	}
	data := page{Title: "SAML identity provider", User: &session.User, CSRF: session.CSRFToken, SAMLProviders: providers, SAMLStaged: staged}
	h.samlIdPDetails(r.Context(), &data)
	return data, nil
}

func (h *handler) samlAdmin(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "applications.read")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.samlAdminPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "saml.html", data)
}

func (h *handler) samlAction(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session) error) {
	h.samlActionTo(w, r, msg, run, func() string { return "/admin/saml" })
}

func (h *handler) samlActionTo(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session) error, next func() string) {
	session, allowed, err := h.permission(r, "applications.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err = run(session); err != nil {
		data, _ := h.samlAdminPage(r, session)
		data.Error = err.Error()
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "saml.html", data)
		return
	}
	if msg != "" {
		h.flash(w, msg)
	}
	http.Redirect(w, r, next(), http.StatusSeeOther)
}

func (h *handler) samlCreate(w http.ResponseWriter, r *http.Request) {
	entityID := strings.TrimSpace(r.FormValue("entity_id"))
	acs := r.FormValue("acs_urls")
	if acs == "" {
		acs = r.FormValue("acs_url")
	}
	h.samlSPActionTo(w, r, "SAML application created", func(s domain.Session) error {
		return h.backend.CreateSAMLServiceProvider(r.Context(), s.User.ID, r.FormValue("entity_id"), r.FormValue("name"), acs, r.FormValue("name_id_format"), r.RemoteAddr)
	}, func() string {
		// Show the new provider's connection details right after it is registered.
		if sp, err := h.backend.SAMLServiceProviderByEntityID(r.Context(), entityID); err == nil {
			return "/admin/applications?saml_created=" + url.QueryEscape(sp.ID) + "#saml-" + url.PathEscape(sp.ID)
		}
		return "/admin/applications"
	})
}

func (h *handler) samlStatus(w http.ResponseWriter, r *http.Request) {
	h.samlSPAction(w, r, "SAML application updated", func(s domain.Session) error {
		return h.backend.SetSAMLServiceProviderActive(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("active") == "true", r.RemoteAddr)
	})
}

func (h *handler) samlDelete(w http.ResponseWriter, r *http.Request) {
	h.samlSPAction(w, r, "SAML application deleted", func(s domain.Session) error {
		return h.backend.DeleteSAMLServiceProvider(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
	})
}

func (h *handler) samlKeyStage(w http.ResponseWriter, r *http.Request) {
	h.samlAction(w, r, "Signing key staged", func(s domain.Session) error {
		return h.backend.StageSAMLKey(r.Context(), s.User.ID, r.FormValue("key_type"), r.RemoteAddr)
	})
}

func (h *handler) samlKeyActivate(w http.ResponseWriter, r *http.Request) {
	h.samlAction(w, r, "Signing key activated", func(s domain.Session) error { return h.backend.ActivateSAMLKey(r.Context(), s.User.ID, r.RemoteAddr) })
}

// samlKeyImport stages an uploaded certificate and private key as the next SAML signing identity.
func (h *handler) samlKeyImport(w http.ResponseWriter, r *http.Request) {
	h.samlAction(w, r, "Custom signing key staged", func(s domain.Session) error {
		return h.backend.StageSAMLCustomKey(r.Context(), s.User.ID, r.FormValue("certificate"), r.FormValue("private_key"), r.RemoteAddr)
	})
}

// oidcKeyGenerate makes a freshly generated key of the chosen type the OIDC token signing key.
func (h *handler) oidcKeyGenerate(w http.ResponseWriter, r *http.Request) {
	h.samlAction(w, r, "OIDC signing key generated", func(s domain.Session) error {
		kind := r.FormValue("key_type")
		if kind == "" {
			kind = "rsa"
		}
		_, err := h.backend.RotateSigningKey(r.Context(), s.User.ID, kind, r.RemoteAddr)
		return err
	})
}

// oidcKeyImport makes an uploaded RSA private key the OIDC token signing key.
func (h *handler) oidcKeyImport(w http.ResponseWriter, r *http.Request) {
	h.samlAction(w, r, "OIDC signing key imported", func(s domain.Session) error {
		_, err := h.backend.ImportSigningKey(r.Context(), s.User.ID, r.FormValue("private_key"), r.RemoteAddr)
		return err
	})
}

// samlReleasedAttributes is samlAttributes plus the "release only verified email" option (FE-5): when the provider
// has it on and the user's address is not verified, the address is left out wherever it would be released, whether
// through the email source or through a directory attribute or username that happens to hold it, and the caller
// must not use it as the NameID either (the second result).
func samlReleasedAttributes(sp domain.SAMLServiceProvider, user domain.User, groups []string, directory []domain.DirectoryAttribute) (map[string][]string, []string, bool) {
	withheld := sp.VerifiedEmailOnly && !user.EmailVerified
	stored := user.Email
	if withheld {
		user.Email = ""
	}
	attrs, order := samlAttributes(user, groups, directory, sp.Attributes)
	if !withheld || stored == "" {
		return attrs, order, withheld
	}
	var kept []string
	for _, name := range order {
		var values []string
		for _, v := range attrs[name] {
			if !strings.EqualFold(strings.TrimSpace(v), stored) {
				values = append(values, v)
			}
		}
		if len(values) == 0 {
			delete(attrs, name)
			continue
		}
		attrs[name] = values
		kept = append(kept, name)
	}
	return attrs, kept, withheld
}

// samlAttributes builds the attributes of an assertion. Without mappings the
// default set is sent: uid, displayName, email and groups. With mappings only
// the mapped attributes are sent; empty values are left out.
func samlAttributes(user domain.User, groups []string, directory []domain.DirectoryAttribute, mappings []domain.SAMLAttributeMapping) (map[string][]string, []string) {
	attrs := map[string][]string{}
	var order []string
	add := func(name string, values ...string) {
		var kept []string
		for _, v := range values {
			if v != "" {
				kept = append(kept, v)
			}
		}
		if len(kept) == 0 {
			return
		}
		if _, seen := attrs[name]; !seen {
			order = append(order, name)
		}
		attrs[name] = kept
	}
	if len(mappings) == 0 {
		add("uid", user.Username)
		add("displayName", user.DisplayName)
		add("email", user.Email)
		// Group names are directory data: they are released only through an explicit mapping, which needs users.read.
		return attrs, order
	}
	for _, m := range mappings {
		switch m.Source {
		case "user_id":
			add(m.Attribute, user.ID)
		case "username":
			add(m.Attribute, user.Username)
		case "email":
			add(m.Attribute, user.Email)
		case "display_name":
			add(m.Attribute, user.DisplayName)
		case "is_admin":
			add(m.Attribute, strconv.FormatBool(user.IsAdmin))
		case "groups":
			add(m.Attribute, groups...)
		case "static":
			add(m.Attribute, m.Value)
		case "ldap_attribute":
			if v := domain.DirectoryValues(directory, m.Value); len(v) > 0 {
				add(m.Attribute, v[0])
			}
		case "ldap_attribute_all":
			add(m.Attribute, domain.DirectoryValues(directory, m.Value)...)
		case "ldap_dn":
			add(m.Attribute, domain.DirectoryValues(directory, "dn")...)
		}
	}
	return attrs, order
}

// acsRegistered reports whether a requested ACS URL is one of the registered
// ones. Scheme and host compare without regard to case and an explicit
// default port is ignored, since those name the same address. The path and
// query must match exactly, except that "*" in a registered URL matches any
// text there; registration keeps "*" out of the scheme, host and port.
func acsRegistered(registered []string, requested string) bool {
	wantOrigin, wantRest, ok := normalACS(requested)
	if !ok || strings.Contains(requested, "*") || unsafeACSPath(wantRest) {
		return false
	}
	for _, item := range registered {
		haveOrigin, haveRest, ok := normalACS(item)
		if !ok || haveOrigin != wantOrigin {
			continue
		}
		if haveRest == wantRest || (strings.Contains(haveRest, "*") && globMatch(haveRest, wantRest)) {
			return true
		}
	}
	return false
}

// unsafeACSPath refuses a requested path or query that a browser would resolve
// to a different place than the one that was matched: dot segments, encoded
// dots, slashes and backslashes, and empty segments.
func unsafeACSPath(rest string) bool {
	path, _, _ := strings.Cut(rest, "?")
	lower := strings.ToLower(path)
	// ";" starts a path parameter that Tomcat and Spring drop ("/a/..;/b" is "/a/../b" to them), and "%25" allows
	// double encoding ("%252e" is "%2e" after one decoding): neither is matched by the wildcard.
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%25") || strings.Contains(path, ";") || strings.Contains(path, "\\") || strings.Contains(path, "//") {
		return true
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." || seg == "." {
			return true
		}
	}
	return false
}

// normalACS splits a URL into its normalized origin and its path with query.
func normalACS(raw string) (string, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", "", false
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	rest := u.EscapedPath()
	if rest == "" {
		rest = "/"
	}
	if u.RawQuery != "" || u.ForceQuery {
		rest += "?" + u.RawQuery
	}
	return scheme + "://" + host, rest, true
}

// globMatch matches value against a pattern in which "*" stands for any text,
// including "/" and "?".
func globMatch(pattern, value string) bool {
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	value = value[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(value, part)
		if i < 0 {
			return false
		}
		value = value[i+len(part):]
	}
	return strings.HasSuffix(value, last) && len(value) >= len(last)
}
