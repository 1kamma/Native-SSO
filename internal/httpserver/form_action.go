package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// baseCSP is the policy every response gets from securityHeaders.
const baseCSP = "default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// signInPages end in a redirect to an application: browsers apply form-action
// to every redirect that follows a form submission, so with form-action 'self'
// the final hop to the app's callback is silently blocked and the user is left
// on the page. These pages allow the origins of registered applications.
var signInPages = map[string]bool{"login.html": true, "login_mfa.html": true, "login_challenge.html": true, "step_up.html": true}

// formActionCSP returns the policy for a page, widened only where the form's
// redirect chain can leave NativeSSO.
func (h *handler) formActionCSP(name string, data page) string {
	var origins []string
	switch {
	case name == "authorize.html" && data.Authorize != nil:
		// The request was validated: redirect_uri is registered for this client.
		if origin := originOf(data.Authorize["redirect_uri"]); origin != "" {
			origins = []string{origin}
		}
	case signInPages[name]:
		origins = h.applicationOrigins(context.Background())
	}
	if len(origins) == 0 {
		return ""
	}
	return strings.Replace(baseCSP, "form-action 'self'", "form-action 'self' "+strings.Join(origins, " "), 1)
}

// applicationOrigins lists the origins of OIDC redirect URIs and proxy apps.
func (h *handler) applicationOrigins(ctx context.Context) []string {
	set := map[string]bool{}
	if clients, err := h.backend.ListOIDCClients(ctx); err == nil {
		for _, c := range clients {
			for _, uri := range c.RedirectURIs {
				if o := originOf(uri); o != "" {
					set[o] = true
				}
			}
		}
	}
	if apps, err := h.backend.ListProxyApps(ctx); err == nil {
		for _, a := range apps {
			if a.Active {
				if o := originOf(a.ExternalURL); o != "" {
					set[o] = true
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for o := range set {
		out = append(out, o)
	}
	sort.Strings(out)
	return out
}

// originOf returns scheme://host[:port] for an absolute http(s) URL; anything
// else (custom schemes, characters that could break the header) is dropped.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	origin := u.Scheme + "://" + u.Host
	if strings.ContainsAny(origin, " ;,'\"\r\n\t") {
		return ""
	}
	return origin
}

func setFormActionCSP(w http.ResponseWriter, policy string) {
	if policy != "" {
		w.Header().Set("Content-Security-Policy", policy)
	}
}
