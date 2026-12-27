package httpserver

import (
	"database/sql"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/safehttp"
)

const (
	outpostPrefix      = "/outpost.nativesso/"
	outpostCookie      = "nativesso_outpost"
	outpostStateCookie = "nativesso_outpost_state"
	proxyHostTTL       = 5 * time.Second
)

type proxyHostEntry struct {
	app     domain.ProxyApp
	found   bool
	expires time.Time
}

// proxyAppForHost looks an application up by host with a short cache so the
// reverse-proxy path does not query the database on every request.
func (h *handler) proxyAppForHost(r *http.Request, host string) (domain.ProxyApp, bool) {
	host = strings.ToLower(host)
	h.proxyMu.Lock()
	if e, ok := h.proxyHosts[host]; ok && time.Now().Before(e.expires) {
		h.proxyMu.Unlock()
		return e.app, e.found
	}
	h.proxyMu.Unlock()
	app, err := h.backend.ProxyAppByHost(r.Context(), host)
	found := err == nil
	if err != nil && err != sql.ErrNoRows {
		return domain.ProxyApp{}, false
	}
	h.proxyMu.Lock()
	if len(h.proxyHosts) >= 1000 {
		for k, e := range h.proxyHosts {
			if time.Now().After(e.expires) {
				delete(h.proxyHosts, k)
			}
		}
		if len(h.proxyHosts) >= 1000 {
			h.proxyHosts = map[string]proxyHostEntry{}
		}
	}
	h.proxyHosts[host] = proxyHostEntry{app, found, time.Now().Add(proxyHostTTL)}
	h.proxyMu.Unlock()
	return app, found
}

func (h *handler) clearProxyCache() {
	h.proxyMu.Lock()
	h.proxyHosts = map[string]proxyHostEntry{}
	h.proxyMu.Unlock()
}

// forwardedHost is the host the browser asked for, as reported by the proxy.
func forwardedHost(r *http.Request) string {
	// Only a trusted proxy may say which host the browser asked for.
	if trusted, _ := r.Context().Value(trustedPeerKey{}).(bool); !trusted {
		return r.Host
	}
	if v := r.Header.Get("X-Forwarded-Host"); v != "" {
		// A proxy that appends to a header the client already sent leaves the client's value first; the last element
		// is the one the trusted proxy itself added.
		parts := strings.Split(v, ",")
		return strings.TrimSpace(parts[len(parts)-1])
	}
	// ingress-nginx and some others describe the original request in X-Original-URL instead
	if v := r.Header.Get("X-Original-Url"); v != "" {
		if u, err := url.Parse(v); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return r.Host
}

// originalPath is where the browser was heading, as reported by the proxy.
func originalPath(r *http.Request) string {
	for _, name := range []string{"X-Forwarded-Uri", "X-Original-Uri"} {
		if v := safeNext(r.Header.Get(name)); v != "" {
			return v
		}
	}
	if v := r.Header.Get("X-Original-Url"); v != "" {
		if u, err := url.Parse(v); err == nil {
			if p := safeNext(u.RequestURI()); p != "" {
				return p
			}
		}
	}
	return ""
}

func cleanHeader(v string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(v) }

func (h *handler) setIdentityHeaders(header http.Header, user domain.User, groups []string) {
	// The header is a comma-separated list: a group whose name contains a comma would inject further groups.
	safe := make([]string, 0, len(groups))
	for _, g := range groups {
		if !strings.ContainsAny(g, ",\r\n") {
			safe = append(safe, g)
		}
	}
	joined := cleanHeader(strings.Join(safe, ","))
	for prefix, name := range map[string]string{"X-NativeSSO-User": user.Username, "X-NativeSSO-Email": user.Email, "X-NativeSSO-Name": user.DisplayName, "X-NativeSSO-Uid": user.ID, "Remote-User": user.Username, "Remote-Email": user.Email, "Remote-Name": user.DisplayName} {
		header.Set(prefix, cleanHeader(name))
	}
	header.Set("X-NativeSSO-Groups", joined)
	header.Set("Remote-Groups", joined)
}

func stripIdentityHeaders(header http.Header) {
	for name := range header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-nativesso-") || strings.HasPrefix(lower, "remote-") || strings.HasPrefix(lower, "x-forwarded-user") ||
			strings.HasPrefix(lower, "x-forwarded-email") || strings.HasPrefix(lower, "x-forwarded-preferred-username") ||
			strings.HasPrefix(lower, "x-forwarded-groups") || strings.HasPrefix(lower, "x-auth-request-") ||
			strings.HasPrefix(lower, "x-remote-") || strings.HasPrefix(lower, "x-webauth-") || lower == "x-authentik-username" {
			header.Del(name)
		}
	}
}

// outpostCookieValue reads an outpost cookie. Over an HTTPS identity provider only a cookie that arrived with the
// __Host- prefix is trusted for an https application; an application served over plain HTTP cannot use the prefix, so
// for it the unprefixed cookie (passed on under quarantinePrefix by hostCookies) is the genuine one. For an https
// application a plain cookie is ignored: it could have been planted from a sibling subdomain (login fixation).
func (h *handler) outpostCookieValue(r *http.Request, app domain.ProxyApp, name string) (string, bool) {
	if strings.HasPrefix(h.config.Issuer, "https://") && strings.HasPrefix(strings.ToLower(app.ExternalURL), "http://") {
		name = quarantinePrefix + name
	}
	cookie, err := r.Cookie(name)
	if err != nil {
		return "", false
	}
	return cookie.Value, true
}

// proxySession returns the signed-in user of an application request, or false.
func (h *handler) proxySession(r *http.Request, app domain.ProxyApp) (domain.User, bool) {
	value, found := h.outpostCookieValue(r, app, outpostCookie)
	if !found {
		return domain.User{}, false
	}
	user, err := h.backend.ProxySessionUser(r.Context(), value, app.ID)
	if err != nil {
		return domain.User{}, false
	}
	return user, true
}

// proxyAllowed reports whether the signed-in user may still use the application, including the sign-in method and
// assurance it currently requires (FE-11).
func (h *handler) proxyAllowed(r *http.Request, app domain.ProxyApp, user domain.User) (bool, error) {
	allowed, err := h.backend.ProxyUserAllowed(r.Context(), app, user.ID)
	if err != nil || !allowed {
		return false, err
	}
	value, found := h.outpostCookieValue(r, app, outpostCookie)
	if !found {
		return false, nil
	}
	return h.backend.ProxySessionMeetsAccess(r.Context(), value, app, user.ID)
}

func (h *handler) outpostCookie(w http.ResponseWriter, app domain.ProxyApp, name, value string, lifetime time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(lifetime.Seconds()), Expires: time.Now().Add(lifetime), Secure: strings.HasPrefix(app.ExternalURL, "https://"), HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func startURL(app domain.ProxyApp, returnPath string) string {
	return app.ExternalURL + outpostPrefix + "start?rd=" + url.QueryEscape(returnPath)
}

func wantsHTML(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html")
}

func (h *handler) registerOutpost() {
	h.mux.HandleFunc("GET "+outpostPrefix+"auth", func(w http.ResponseWriter, r *http.Request) { h.forwardAuth(w, r, false) })
	h.mux.HandleFunc("GET "+outpostPrefix+"auth/nginx", func(w http.ResponseWriter, r *http.Request) { h.forwardAuth(w, r, true) })
	// Proxies that append the original path and method to the check URL (Envoy ext_authz)
	// land here; the answer is the same as for /auth.
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		h.mux.HandleFunc(method+" "+outpostPrefix+"auth/{rest...}", func(w http.ResponseWriter, r *http.Request) {
			// the proxy appended the path (and query) the browser asked for
			if originalPath(r) == "" {
				target := "/" + r.PathValue("rest")
				if r.URL.RawQuery != "" {
					target += "?" + r.URL.RawQuery
				}
				r.Header.Set("X-Forwarded-Uri", target)
			}
			h.forwardAuth(w, r, false)
		})
	}
	h.mux.HandleFunc("GET "+outpostPrefix+"start", h.outpostStart)
	h.mux.HandleFunc("GET "+outpostPrefix+"authorize", h.outpostAuthorize)
	h.mux.HandleFunc("GET "+outpostPrefix+"callback", h.outpostCallback)
	h.mux.HandleFunc("GET "+outpostPrefix+"sign_out", h.outpostSignOut)
	h.mux.HandleFunc("GET /admin/proxy", h.proxyAdmin)
	h.mux.HandleFunc("POST /admin/proxy", h.proxyCreate)
	h.mux.HandleFunc("POST /admin/proxy/status", h.proxyStatus)
	h.mux.HandleFunc("POST /admin/proxy/delete", h.proxyDelete)
}

// forwardAuth answers a reverse proxy's authentication subrequest. Unknown
// hosts are denied. With nginx the answer is always 401 so error_page can
// redirect; other proxies pass a 302 from here straight to the browser.
func (h *handler) forwardAuth(w http.ResponseWriter, r *http.Request, nginx bool) {
	w.Header().Set("Cache-Control", "no-store")
	app, ok := h.proxyAppForHost(r, forwardedHost(r))
	if !ok {
		http.Error(w, "no application is configured for this host", http.StatusForbidden)
		return
	}
	user, signedIn := h.proxySession(r, app)
	if !signedIn {
		if !nginx && wantsHTML(r) {
			uri := originalPath(r)
			if uri == "" {
				uri = "/"
			}
			http.Redirect(w, r, startURL(app, uri), http.StatusFound)
			return
		}
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	allowed, err := h.proxyAllowed(r, app, user)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		http.Error(w, "you do not have access to this application", http.StatusForbidden)
		return
	}
	groups, err := h.backend.UserGroupNames(r.Context(), user.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.setIdentityHeaders(w.Header(), user, groups)
	w.WriteHeader(http.StatusOK)
}

func (h *handler) outpostStart(w http.ResponseWriter, r *http.Request) {
	app, ok := h.proxyAppForHost(r, forwardedHost(r))
	if !ok {
		http.NotFound(w, r)
		return
	}
	rd := safeNext(r.URL.Query().Get("rd"))
	// rd_raw takes the rest of the query verbatim. It exists for proxies (plain nginx) that cannot
	// URL-encode $request_uri: "start?rd_raw=/a?b=1&c=2" must keep "&c=2" as part of the target.
	if raw := r.URL.RawQuery; strings.HasPrefix(raw, "rd_raw=") {
		rd = safeNext(raw[len("rd_raw="):])
	}
	if rd == "" || len(rd) > 2048 {
		rd = "/"
	}
	state, err := h.backend.CreateProxyLogin(r.Context(), app.ID, rd)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.outpostCookie(w, app, outpostStateCookie, state, 10*time.Minute)
	http.Redirect(w, r, h.config.Issuer+outpostPrefix+"authorize?"+url.Values{"app": {app.ID}, "state": {state}}.Encode(), http.StatusSeeOther)
}

// outpostAuthorize runs on the NativeSSO host, where the user's main session lives.
func (h *handler) outpostAuthorize(w http.ResponseWriter, r *http.Request) {
	if iu, err := url.Parse(h.config.Issuer); err != nil || !strings.EqualFold(iu.Host, r.Host) {
		http.NotFound(w, r)
		return
	}
	session, signedIn := currentSession(r)
	if !signedIn {
		http.Redirect(w, r, h.loginURL(r.Context(), r.URL.RequestURI(), domain.AppProxy, r.URL.Query().Get("app")), http.StatusSeeOther)
		return
	}
	app, err := h.backend.ProxyAppByID(r.Context(), r.URL.Query().Get("app"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !h.enforceAppAccess(w, r, session, domain.AppProxy, app.ID, r.URL.RequestURI(), true, func(_, message string) { http.Error(w, message, http.StatusForbidden) }) {
		return
	}
	idpToken := ""
	if cookie, cookieErr := r.Cookie("nativesso_session"); cookieErr == nil {
		idpToken = cookie.Value
	}
	code, err := h.backend.AuthorizeProxyLogin(r.Context(), r.URL.Query().Get("state"), app.ID, session.User.ID, idpToken)
	if err != nil {
		http.Error(w, "this sign-in link has expired; start again from the application", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, app.ExternalURL+outpostPrefix+"callback?"+url.Values{"code": {code}, "state": {r.URL.Query().Get("state")}}.Encode(), http.StatusSeeOther)
}

func (h *handler) outpostCallback(w http.ResponseWriter, r *http.Request) {
	app, ok := h.proxyAppForHost(r, forwardedHost(r))
	if !ok {
		http.NotFound(w, r)
		return
	}
	state, code := r.URL.Query().Get("state"), r.URL.Query().Get("code")
	cookieState, found := h.outpostCookieValue(r, app, outpostStateCookie)
	if state == "" || code == "" || !found || cookieState != state {
		http.Error(w, "invalid sign-in state", http.StatusBadRequest)
		return
	}
	lifetime := time.Duration(app.SessionHours) * time.Hour
	token, returnPath, err := h.backend.ConsumeProxyLogin(r.Context(), state, code, app.ID, lifetime)
	if err != nil {
		http.Error(w, "this sign-in link has expired; start again from the application", http.StatusBadRequest)
		return
	}
	h.outpostCookie(w, app, outpostStateCookie, "", -time.Hour)
	h.outpostCookie(w, app, outpostCookie, token, lifetime)
	http.Redirect(w, r, safeNextOrRoot(returnPath), http.StatusSeeOther)
}

func safeNextOrRoot(p string) string {
	if s := safeNext(p); s != "" {
		return s
	}
	return "/"
}

func (h *handler) outpostSignOut(w http.ResponseWriter, r *http.Request) {
	app, ok := h.proxyAppForHost(r, forwardedHost(r))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if value, found := h.outpostCookieValue(r, app, outpostCookie); found {
		_ = h.backend.DeleteProxySession(r.Context(), value)
	}
	h.outpostCookie(w, app, outpostCookie, "", -time.Hour)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// proxyIntercept sits in front of everything: requests for a host registered in
// "proxy" mode are authenticated and forwarded to the upstream application.
// Outpost endpoints themselves (and every other host) continue to the router.
func (h *handler) proxyIntercept(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, outpostPrefix) {
			next.ServeHTTP(w, r)
			return
		}
		app, ok := h.proxyAppForHost(r, r.Host)
		if !ok || app.Mode != "proxy" {
			next.ServeHTTP(w, r)
			return
		}
		h.serveProxy(w, r, app)
	})
}

func (h *handler) serveProxy(w http.ResponseWriter, r *http.Request, app domain.ProxyApp) {
	user, signedIn := h.proxySession(r, app)
	if !signedIn {
		if wantsHTML(r) {
			http.Redirect(w, r, startURL(app, r.URL.RequestURI()), http.StatusFound)
			return
		}
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	allowed, err := h.proxyAllowed(r, app, user)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		http.Error(w, "you do not have access to this application", http.StatusForbidden)
		return
	}
	groups, err := h.backend.UserGroupNames(r.Context(), user.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	target, err := url.Parse(app.UpstreamURL)
	if err != nil {
		h.internalError(w, err)
		return
	}
	proxy := &httputil.ReverseProxy{
		Transport: safehttp.Transport(),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
			stripIdentityHeaders(pr.Out.Header)
			h.setIdentityHeaders(pr.Out.Header, user, groups)
			// the application never sees the outpost session token
			cookies := pr.In.Cookies()
			pr.Out.Header.Del("Cookie")
			for _, c := range cookies {
				if c.Name != outpostCookie && c.Name != outpostStateCookie && c.Name != quarantinePrefix+outpostCookie && c.Name != quarantinePrefix+outpostStateCookie {
					pr.Out.AddCookie(c)
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "the application is unavailable", http.StatusBadGateway)
		},
	}
	// The server-wide read/write deadlines suit pages, not proxied uploads, downloads and streams.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	proxy.ServeHTTP(w, r)
}

// ---- administration ----

func (h *handler) proxyAdminData(r *http.Request, session domain.Session) (page, error) {
	apps, err := h.backend.ListProxyApps(r.Context())
	if err != nil {
		return page{}, err
	}
	groups, err := h.backend.ListGroups(r.Context())
	if err != nil {
		return page{}, err
	}
	data := page{Title: "Proxy applications", User: &session.User, CSRF: session.CSRFToken, ProxyApps: apps, Groups: groups}
	return data, h.attachAccess(r, session, "/admin/proxy", &data)
}

func (h *handler) proxyAdmin(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "proxy.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.proxyAdminData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "proxy.html", data)
}

func (h *handler) proxyAction(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session) error) {
	h.adminAction(w, r, "proxy.manage", "proxy.html", "/admin/proxy", msg, func(s domain.Session) (page, error) { return h.proxyAdminData(r, s) }, func(s domain.Session) error {
		defer h.clearProxyCache()
		return run(s)
	})
}

func (h *handler) proxyCreate(w http.ResponseWriter, r *http.Request) {
	h.proxyAction(w, r, "Proxy application created", func(s domain.Session) error {
		hours := 0
		if v := strings.TrimSpace(r.FormValue("session_hours")); v != "" {
			for _, c := range v {
				if c < '0' || c > '9' {
					hours = -1
					break
				}
				hours = hours*10 + int(c-'0')
			}
		}
		return h.backend.CreateProxyApp(r.Context(), s.User.ID, domain.ProxyApp{Name: r.FormValue("name"), ExternalURL: r.FormValue("external_url"), Mode: r.FormValue("mode"), UpstreamURL: r.FormValue("upstream_url"), RequiredGroupID: r.FormValue("required_group_id"), SessionHours: hours}, h.config.Issuer, r.RemoteAddr)
	})
}

func (h *handler) proxyStatus(w http.ResponseWriter, r *http.Request) {
	h.proxyAction(w, r, "Proxy application updated", func(s domain.Session) error {
		return h.backend.SetProxyAppActive(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("active") == "true", r.RemoteAddr)
	})
}

func (h *handler) proxyDelete(w http.ResponseWriter, r *http.Request) {
	h.proxyAction(w, r, "Proxy application deleted", func(s domain.Session) error {
		return h.backend.DeleteProxyApp(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
	})
}
