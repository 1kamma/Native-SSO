package httpserver

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/keys"
	protocol "nativesso/internal/oidc"
)

func (h *handler) discovery(w http.ResponseWriter, r *http.Request) {
	if !h.config.OIDCEnabled {
		http.NotFound(w, r)
		return
	}
	issuer := h.config.Issuer
	// Advertise the algorithms of the keys actually published (RS256 unless the operator chose another key type).
	algs := []string{}
	seen := map[string]bool{}
	if published, err := h.backend.SigningPublicKeys(r.Context()); err == nil {
		for _, k := range published {
			if a, aerr := keys.For(k.Key); aerr == nil && !seen[a.JWS] {
				seen[a.JWS] = true
				algs = append(algs, a.JWS)
			}
		}
	}
	if len(algs) == 0 {
		algs = []string{"RS256"}
	}
	writeObject(w, http.StatusOK, map[string]any{
		"issuer":                 issuer,
		"authorization_endpoint": issuer + "/oauth2/authorize",
		"token_endpoint":         issuer + "/oauth2/token",
		"revocation_endpoint":    issuer + "/oauth2/revoke",
		"revocation_endpoint_auth_methods_supported":     []string{"client_secret_basic", "client_secret_post", "none"},
		"userinfo_endpoint":                              issuer + "/oauth2/userinfo",
		"jwks_uri":                                       issuer + "/oauth2/jwks",
		"authorization_response_iss_parameter_supported": true,
		"request_parameter_supported":                    false,
		"request_uri_parameter_supported":                false,
		"claims_parameter_supported":                     false,
		"response_modes_supported":                       []string{"query"},
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          algs,
		"scopes_supported":                               []string{"openid", "profile", "email", "groups", "offline_access"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"claims_supported":                               []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "at_hash", "nonce", "preferred_username", "name", "email", "email_verified", "groups"},
	})
}

func (h *handler) jwks(w http.ResponseWriter, r *http.Request) {
	if !h.oidcEnabled(w) {
		return
	}
	signing, err := h.backend.SigningPublicKeys(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	published := []any{}
	for _, k := range signing {
		if jwk := protocol.PublicJWK(k.Key, k.KID); jwk != nil {
			published = append(published, jwk)
		}
	}
	writeObject(w, http.StatusOK, map[string]any{"keys": published})
}

// authError is an authorization request failure. Once the client and redirect
// URI are validated, errors go back to the client as redirect parameters.
type authError struct {
	code, description  string
	redirectURI, state string // set only when the error may be sent to the client
}

func (e *authError) Error() string { return e.description }

func (h *handler) failAuthorization(w http.ResponseWriter, r *http.Request, e *authError) {
	if e.redirectURI == "" {
		oauthError(w, http.StatusBadRequest, e.code, e.description)
		return
	}
	h.redirectAuthorization(w, r, e.redirectURI, e.state, "", e.code, e.description)
}

func (h *handler) authorizeGet(w http.ResponseWriter, r *http.Request) {
	if !h.oidcEnabled(w) {
		return
	}
	client, params, authErr := h.validAuthorizationRequest(r)
	if authErr != nil {
		h.failAuthorization(w, r, authErr)
		return
	}
	reply := func(code, description string) {
		h.failAuthorization(w, r, &authError{code: code, description: description, redirectURI: params["redirect_uri"], state: params["state"]})
	}
	prompts := strings.Fields(params["prompt"])
	promptNone, promptLogin, promptConsent := false, false, false
	for _, prompt := range prompts {
		switch prompt {
		case "none":
			promptNone = true
		case "login":
			promptLogin = true
		case "consent":
			promptConsent = true
		case "select_account":
		default:
			reply("invalid_request", "unsupported prompt value")
			return
		}
	}
	if promptNone && len(prompts) > 1 {
		reply("invalid_request", "prompt=none cannot be combined with other values")
		return
	}
	maxAge := -1
	if raw := params["max_age"]; raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 {
			reply("invalid_request", "max_age must be a non-negative integer")
			return
		}
		maxAge = value
	}
	session, ok := currentSession(r)
	if !ok && promptNone {
		reply("login_required", "user is not authenticated")
		return
	}
	// prompt=login and max_age ask for a fresh sign-in. The user is sent to sign in with a signed login_after marker
	// added to the return URL (prompt and max_age stay in it). The code is issued only once the session was
	// established at or after the marker, so a stale session that survives (anyone opening the return URL) gets
	// nothing, and a stripped or forged marker is refused or sends the user back to sign in (FE-7).
	if ok && (promptLogin || maxAge >= 0) {
		after, marked := validLoginAfter(r.URL.Query().Get("login_after"), client.ID, time.Now())
		fresh := marked && session.AuthenticatedAt.Unix() >= after
		if !marked {
			fresh = !promptLogin && time.Since(session.AuthenticatedAt) <= time.Duration(maxAge)*time.Second
		}
		if !fresh {
			if promptNone {
				reply("login_required", "re-authentication is required")
				return
			}
			// Leave the current session alone until a new sign-in succeeds (ending it here would let any page sign the
			// user out with a GET); the new sign-in replaces the session (startSession).
			next := *r.URL
			query := next.Query()
			query.Set("login_after", newLoginAfter(client.ID, time.Now()))
			next.RawQuery = query.Encode()
			http.Redirect(w, r, h.loginURL(r.Context(), next.RequestURI(), domain.AppOIDC, client.ID), http.StatusSeeOther)
			return
		}
	}
	if !ok {
		http.Redirect(w, r, h.loginURL(r.Context(), r.URL.RequestURI(), domain.AppOIDC, client.ID), http.StatusSeeOther)
		return
	}
	if !h.enforceAppAccess(w, r, session, domain.AppOIDC, client.ID, r.URL.RequestURI(), !promptNone, reply) {
		return
	}
	// Skip the consent screen for trusted clients unless the client explicitly requests it.
	if client.SkipConsent && !promptConsent {
		code, err := h.backend.CreateAuthorizationCode(r.Context(), session.User.ID, client.ID, params["redirect_uri"], params["scope"], params["nonce"], params["code_challenge"], session.AuthenticatedAt, sessionAssurance(session))
		if err != nil {
			h.internalError(w, err)
			return
		}
		h.redirectAuthorization(w, r, params["redirect_uri"], params["state"], code, "", "")
		return
	}
	if promptNone {
		reply("consent_required", "user consent is required")
		return
	}
	h.render(w, "authorize.html", page{Title: "Authorize application", User: &session.User, Client: &client, CSRF: session.CSRFToken, Authorize: params})
}

func (h *handler) authorizePost(w http.ResponseWriter, r *http.Request) {
	if !h.oidcEnabled(w) {
		return
	}
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	client, params, authErr := h.validAuthorizationRequest(r)
	if authErr != nil {
		h.failAuthorization(w, r, authErr)
		return
	}
	if r.FormValue("decision") != "allow" {
		h.redirectAuthorization(w, r, params["redirect_uri"], params["state"], "", "access_denied", "the user denied the request")
		return
	}
	if !h.enforceAppAccess(w, r, session, domain.AppOIDC, client.ID, "", false, func(code, message string) {
		h.redirectAuthorization(w, r, params["redirect_uri"], params["state"], "", code, message)
	}) {
		return
	}
	code, err := h.backend.CreateAuthorizationCode(r.Context(), session.User.ID, client.ID, params["redirect_uri"], params["scope"], params["nonce"], params["code_challenge"], session.AuthenticatedAt, sessionAssurance(session))
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.redirectAuthorization(w, r, params["redirect_uri"], params["state"], code, "", "")
}

func (h *handler) validAuthorizationRequest(r *http.Request) (domain.OIDCClient, map[string]string, *authError) {
	if err := r.ParseForm(); err != nil {
		return domain.OIDCClient{}, nil, &authError{code: "invalid_request", description: "invalid form"}
	}
	params := map[string]string{}
	for _, name := range []string{"client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "prompt", "max_age"} {
		params[name] = r.FormValue(name)
	}
	// Until the client and redirect URI are verified, errors must never be redirected.
	client, err := h.backend.OIDCClient(r.Context(), params["client_id"])
	if err != nil {
		return domain.OIDCClient{}, nil, &authError{code: "invalid_request", description: "unknown client"}
	}
	if !hasRedirect(client.RedirectURIs, params["redirect_uri"]) {
		return domain.OIDCClient{}, nil, &authError{code: "invalid_request", description: "redirect_uri is not registered"}
	}
	fail := func(code, description string) (domain.OIDCClient, map[string]string, *authError) {
		return domain.OIDCClient{}, nil, &authError{code: code, description: description, redirectURI: params["redirect_uri"], state: params["state"]}
	}
	// Request objects are not supported; OpenID Connect Core 6.1/6.2 requires saying so with these errors.
	if r.FormValue("request") != "" {
		return fail("request_not_supported", "the request parameter is not supported")
	}
	if r.FormValue("request_uri") != "" {
		return fail("request_uri_not_supported", "the request_uri parameter is not supported")
	}
	if r.FormValue("response_type") != "code" {
		return fail("unsupported_response_type", "response_type must be code")
	}
	if params["state"] == "" {
		return fail("invalid_request", "state is required")
	}
	if params["code_challenge"] == "" && params["code_challenge_method"] == "" && client.Confidential && client.PKCEOptional {
		// PKCE turned off for this confidential client; the token request must then carry no verifier.
	} else if params["code_challenge_method"] != "S256" || len(params["code_challenge"]) != 43 {
		return fail("invalid_request", "S256 PKCE is required (code_challenge with code_challenge_method=S256)")
	}
	scope, err := protocol.NormalizeScopes(params["scope"])
	if err != nil {
		return fail("invalid_scope", err.Error())
	}
	for _, requested := range strings.Fields(scope) {
		if !client.ScopeAllowed(requested) {
			return fail("invalid_scope", "this application is not allowed the scope "+requested)
		}
	}
	params["scope"] = scope
	return client, params, nil
}

func (h *handler) redirectAuthorization(w http.ResponseWriter, r *http.Request, redirectURI, state, code, failure, description string) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "invalid redirect", http.StatusBadRequest)
		return
	}
	query := target.Query()
	if code != "" {
		query.Set("code", code)
	} else {
		query.Set("error", failure)
		if description != "" {
			query.Set("error_description", description)
		}
	}
	if state != "" {
		query.Set("state", state)
	}
	query.Set("iss", h.config.Issuer)
	target.RawQuery = query.Encode()
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

func (h *handler) token(w http.ResponseWriter, r *http.Request) {
	if !h.oidcEnabled(w) {
		return
	}
	if err := r.ParseForm(); err != nil || secretsInURL(r) {
		oauthError(w, http.StatusBadRequest, "invalid_request", "invalid form: parameters must be sent in the request body")
		return
	}
	clientID, secret, ok := r.BasicAuth()
	if !ok {
		clientID, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	client, err := h.backend.AuthenticateOIDCClient(r.Context(), clientID, secret)
	if err != nil {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		grant, err := h.backend.ConsumeAuthorizationCode(r.Context(), r.PostFormValue("code"), client.ID, r.PostFormValue("redirect_uri"), r.PostFormValue("code_verifier"))
		if err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "authorization code or verifier is invalid")
			return
		}
		if !h.tokenAccessAllowed(r, grant.User.ID, client.ID) {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the user no longer has access to this application")
			return
		}
		access, refresh, err := h.backend.IssueOIDCTokens(r.Context(), grant.User.ID, client.ID, grant.Scope, grant.AuthTime, grant.Assurance)
		if err != nil {
			h.internalError(w, err)
			return
		}
		h.writeTokenSet(w, r, client.ID, grant.User, grant.Scope, grant.Nonce, access, refresh, grant.AuthTime)
	case "refresh_token":
		grant, access, refresh, err := h.backend.RotateRefreshToken(r.Context(), r.PostFormValue("refresh_token"), client.ID)
		if err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid")
			return
		}
		if !h.tokenAccessAllowed(r, grant.User.ID, client.ID) {
			_ = h.backend.RevokeOIDCToken(r.Context(), refresh, client.ID, "refresh_token")
			_ = h.backend.RevokeOIDCToken(r.Context(), access, client.ID, "access_token")
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the user no longer has access to this application")
			return
		}
		// A scope withdrawn from the client since the token was issued is not carried forward by a refresh.
		for _, granted := range strings.Fields(grant.Scope) {
			if !client.ScopeAllowed(granted) {
				_ = h.backend.RevokeOIDCToken(r.Context(), refresh, client.ID, "refresh_token")
				_ = h.backend.RevokeOIDCToken(r.Context(), access, client.ID, "access_token")
				oauthError(w, http.StatusBadRequest, "invalid_scope", "this application is no longer allowed the scope "+granted)
				return
			}
		}
		h.writeTokenSet(w, r, client.ID, grant.User, grant.Scope, "", access, refresh, grant.AuthTime)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant type is not supported")
	}
}

// revoke implements RFC 7009 token revocation.
func (h *handler) revoke(w http.ResponseWriter, r *http.Request) {
	if !h.oidcEnabled(w) {
		return
	}
	if err := r.ParseForm(); err != nil || secretsInURL(r) {
		oauthError(w, http.StatusBadRequest, "invalid_request", "invalid form: parameters must be sent in the request body")
		return
	}
	clientID, secret, ok := r.BasicAuth()
	if !ok {
		clientID, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	client, err := h.backend.AuthenticateOIDCClient(r.Context(), clientID, secret)
	if err != nil {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	token := r.PostFormValue("token")
	if token == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	if err := h.backend.RevokeOIDCToken(r.Context(), token, client.ID, r.PostFormValue("token_type_hint")); err != nil {
		h.internalError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (h *handler) writeTokenSet(w http.ResponseWriter, r *http.Request, clientID string, user domain.User, scope, nonce, access, refresh string, authTime time.Time) {
	key, kid, err := h.backend.SigningKey(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	extra, err := h.backend.ResolveClaims(r.Context(), user, clientID, scope)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if extra == nil {
		extra = map[string]any{}
	}
	alg, err := keys.For(key.Public())
	if err != nil {
		h.internalError(w, err)
		return
	}
	extra["at_hash"] = protocol.AccessTokenHash(access, alg)
	if !authTime.IsZero() {
		extra["auth_time"] = authTime.Unix()
	}
	idToken, err := protocol.SignIDTokenForScope(key, kid, h.config.Issuer, clientID, nonce, user, time.Now().UTC(), extra, scope)
	if err != nil {
		h.internalError(w, err)
		return
	}
	response := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600, "scope": scope, "id_token": idToken}
	if refresh != "" {
		response["refresh_token"] = refresh
	}
	writeObject(w, http.StatusOK, response)
}

func (h *handler) userinfo(w http.ResponseWriter, r *http.Request) {
	if !h.oidcEnabled(w) {
		return
	}
	value := r.Header.Get("Authorization")
	if !strings.HasPrefix(value, "Bearer ") {
		oauthError(w, http.StatusUnauthorized, "invalid_token", "bearer token is required")
		return
	}
	user, scope, err := h.backend.UserByAccessToken(r.Context(), strings.TrimSpace(strings.TrimPrefix(value, "Bearer ")))
	if err != nil {
		oauthError(w, http.StatusUnauthorized, "invalid_token", "token is invalid or expired")
		return
	}
	claims := map[string]any{}
	if clientID, err := h.backend.AccessTokenClient(r.Context(), strings.TrimSpace(strings.TrimPrefix(value, "Bearer "))); err != nil {
		// Without knowing which application the token belongs to, its access cannot be checked: fail closed.
		oauthError(w, http.StatusUnauthorized, "invalid_token", "token is invalid or expired")
		return
	} else {
		// Removing a user's access to the application also stops its tokens from reading the profile.
		if !h.tokenAccessAllowed(r, user.ID, clientID) {
			oauthError(w, http.StatusUnauthorized, "invalid_token", "the user no longer has access to this application")
			return
		}
		if extra, err := h.backend.ResolveClaims(r.Context(), user, clientID, scope); err == nil {
			for k, v := range extra {
				claims[k] = v
			}
		} else {
			h.internalError(w, err)
			return
		}
	}
	if protocol.ContainsScope(scope, "profile") {
		claims["preferred_username"] = user.Username
		claims["name"] = user.DisplayName
	}
	if protocol.ContainsScope(scope, "email") && user.Email != "" {
		claims["email"] = user.Email
		claims["email_verified"] = user.EmailVerified
	}
	claims["sub"] = user.ID
	writeObject(w, http.StatusOK, claims)
}

func (h *handler) applications(w http.ResponseWriter, r *http.Request) {
	session, scope, err := h.scoped(r, "applications.read", "application")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !scope.Any() {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.applicationsData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if created := r.URL.Query().Get("saml_created"); created != "" {
		for i := range data.SAMLProviders {
			if data.SAMLProviders[i].ID == created {
				data.SAMLCreated = &data.SAMLProviders[i]
			}
		}
	}
	h.render(w, "applications.html", data)
}

// applicationsData builds the Applications page: the OIDC clients the caller
// may read and, for callers with access to every application, the SAML
// service providers with the identity provider's connection details.
func (h *handler) applicationsData(r *http.Request, session domain.Session) (page, error) {
	scope, err := h.backend.ScopeFor(r.Context(), session.User.ID, "applications.read", "application")
	if err != nil {
		return page{}, err
	}
	clients, err := h.visibleClients(r, scope)
	if err != nil {
		return page{}, err
	}
	data := page{Title: "Applications", User: &session.User, Clients: clients, CSRF: session.CSRFToken}
	if scope.All {
		if data.SAMLProviders, err = h.backend.ListSAMLServiceProviders(r.Context()); err != nil {
			return page{}, err
		}
		if data.SAMLWrite, err = h.backend.HasPermission(r.Context(), session.User.ID, "applications.write"); err != nil {
			return page{}, err
		}
		h.samlIdPDetails(r.Context(), &data)
	}
	if err = h.attachAccess(r, session, "/admin/applications", &data); err != nil {
		return page{}, err
	}
	if data.EndpointProtection, err = h.backend.EndpointProtections(r.Context()); err != nil {
		return page{}, err
	}
	return data, nil
}

func (h *handler) visibleClients(r *http.Request, scope domain.Scope) ([]domain.OIDCClient, error) {
	clients, err := h.backend.ListOIDCClients(r.Context())
	if err != nil || scope.All {
		return clients, err
	}
	visible := clients[:0:0]
	for _, client := range clients {
		if scope.Allows(client.ID) {
			visible = append(visible, client)
		}
	}
	return visible, nil
}

func (h *handler) createApplication(w http.ResponseWriter, r *http.Request) {
	session, allowed, permissionErr := h.permission(r, "applications.write")
	if permissionErr != nil {
		h.internalError(w, permissionErr)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	confidential := r.FormValue("client_type") == "confidential"
	client, secret, err := h.backend.CreateOIDCClient(r.Context(), session.User.ID, r.FormValue("name"), strings.Fields(r.FormValue("redirect_uris")), confidential, r.RemoteAddr)
	data, listErr := h.applicationsData(r, session)
	if listErr != nil {
		h.internalError(w, listErr)
		return
	}
	if err != nil {
		data.Error = err.Error()
	} else {
		data.Client, data.ClientSecret = &client, secret
	}
	h.render(w, "applications.html", data)
}

// manageApplication edits, rotates the secret of, or deletes one application.
// The caller needs applications.write on that application.
func (h *handler) manageApplication(w http.ResponseWriter, r *http.Request) {
	session, scope, permissionErr := h.scoped(r, "applications.write", "application")
	if permissionErr != nil {
		h.internalError(w, permissionErr)
		return
	}
	id := r.FormValue("client_id")
	if !scope.Allows(id) || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var err error
	var newSecret string
	switch r.FormValue("action") {
	case "update":
		err = h.backend.UpdateOIDCClient(r.Context(), session.User.ID, id, r.FormValue("name"), strings.Fields(r.FormValue("redirect_uris")), r.RemoteAddr)
	case "rotate":
		newSecret, err = h.backend.RotateOIDCClientSecret(r.Context(), session.User.ID, id, r.RemoteAddr)
	case "delete":
		err = h.backend.DeleteOIDCClient(r.Context(), session.User.ID, id, r.RemoteAddr)
	case "pkce":
		err = h.backend.SetOIDCClientPKCEOptional(r.Context(), session.User.ID, id, r.FormValue("require_pkce") != "true", r.RemoteAddr)
	case "scopes":
		err = h.backend.SetOIDCClientScopes(r.Context(), session.User.ID, id, r.Form["scope"], r.RemoteAddr)
	case "consent":
		err = h.backend.SetOIDCClientSkipConsent(r.Context(), session.User.ID, id, r.FormValue("skip_consent") == "true", r.RemoteAddr)
	case "popup":
		err = h.backend.SetOIDCClientPopupSignIn(r.Context(), session.User.ID, id, r.FormValue("allow_popup") == "true", r.RemoteAddr)
	default:
		err = fmt.Errorf("unknown action")
	}
	if err == nil && newSecret == "" {
		h.flash(w, "Application updated")
		http.Redirect(w, r, "/admin/applications", http.StatusSeeOther)
		return
	}
	data, listErr := h.applicationsData(r, session)
	if listErr != nil {
		h.internalError(w, listErr)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		data.Error = err.Error()
	} else {
		for i := range data.Clients {
			if data.Clients[i].ID == id {
				data.Client, data.ClientSecret = &data.Clients[i], newSecret
			}
		}
	}
	h.render(w, "applications.html", data)
}

func (h *handler) setClaimMapping(w http.ResponseWriter, r *http.Request) {
	session, scope, permissionErr := h.scoped(r, "applications.write", "application")
	if permissionErr != nil {
		h.internalError(w, permissionErr)
		return
	}
	allowed := scope.Allows(r.FormValue("client_id"))
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var err error
	if r.FormValue("action") == "delete" {
		err = h.backend.DeleteClaimMapping(r.Context(), session.User.ID, r.FormValue("client_id"), r.FormValue("claim"), r.RemoteAddr)
	} else {
		err = h.backend.SetClaimMapping(r.Context(), session.User.ID, r.FormValue("client_id"), r.FormValue("claim"), r.FormValue("source"), r.FormValue("value"), r.RemoteAddr)
	}
	if err != nil {
		data, listErr := h.applicationsData(r, session)
		if listErr != nil {
			h.internalError(w, listErr)
			return
		}
		data.Error = err.Error()
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "applications.html", data)
		return
	}
	h.flash(w, "Claim mapping saved")
	http.Redirect(w, r, "/admin/applications", http.StatusSeeOther)
}

func writeObject(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// secretsInURL reports whether a token or revocation request carries credentials in the query string, where they
// would end up in proxy and access logs (RFC 6749 section 2.3.1). FE-12.
func secretsInURL(r *http.Request) bool {
	q := r.URL.Query()
	for _, name := range []string{"client_secret", "code", "refresh_token", "token", "code_verifier"} {
		if q.Has(name) {
			return true
		}
	}
	return false
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	writeObject(w, status, map[string]string{"error": code, "error_description": description})
}

func hasRedirect(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func (h *handler) oidcEnabled(w http.ResponseWriter) bool {
	if h.config.OIDCEnabled {
		return true
	}
	http.Error(w, "OIDC is disabled", http.StatusNotFound)
	return false
}

// newLoginAfter returns a signed "unix.mac" marker: the time from which a session counts as freshly signed in.
func newLoginAfter(clientID string, at time.Time) string {
	return strconv.FormatInt(at.Unix(), 10) + "." + loginAfterMAC(clientID, at.Unix())
}

func loginAfterMAC(clientID string, at int64) string {
	key := csrfKey.Load()
	if key == nil {
		setCSRFKey(nil)
		key = csrfKey.Load()
	}
	mac := hmac.New(sha256.New, *key)
	fmt.Fprintf(mac, "oidc-login-after\x00%s\x00%d", clientID, at)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// validLoginAfter checks a marker issued for this client in the last ten minutes.
func validLoginAfter(token, clientID string, now time.Time) (int64, bool) {
	unix, mac, ok := strings.Cut(token, ".")
	if !ok {
		return 0, false
	}
	at, err := strconv.ParseInt(unix, 10, 64)
	if err != nil || !hmac.Equal([]byte(mac), []byte(loginAfterMAC(clientID, at))) {
		return 0, false
	}
	if age := now.Sub(time.Unix(at, 0)); age < -time.Minute || age > 10*time.Minute {
		return 0, false
	}
	return at, true
}

// sessionAssurance records how a session was opened, so a token issued from it can be re-checked later.
func sessionAssurance(session domain.Session) domain.Assurance {
	return domain.Assurance{Known: true, AuthMethod: session.AuthMethod, Source: session.Source, MFAAt: session.MFAAt}
}
