package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"nativesso/internal/domain"
)

// Applications can accept only some sign-in methods (domain.AppAccess.Methods):
// for example only passkeys, or only one social source. A session records how
// it was opened (domain.Session.Source); a session opened another way is sent
// back to sign in with an accepted method.

// methodAllowed reports whether a session's sign-in is one the application
// accepts. A passkey confirmed by step-up counts as a passkey sign-in.
func methodAllowed(session domain.Session, methods []string) bool {
	if len(methods) == 0 {
		return true
	}
	for _, m := range methods {
		if m == session.Source {
			return true
		}
		if m == "passkey" && session.AuthMethod == "passkey" && session.MFAAt != nil {
			return true
		}
	}
	return false
}

// appRef formats and parses the "kind:id" value that names an application
// in sign-in URLs.
func appRef(kind, id string) string { return kind + ":" + id }

func parseAppRef(value string) (string, string, bool) {
	kind, id, ok := strings.Cut(value, ":")
	if !ok || id == "" || (kind != domain.AppOIDC && kind != domain.AppSAML && kind != domain.AppProxy) {
		return "", "", false
	}
	return kind, id, true
}

// loginURL is the sign-in page for next. When the application accepts only
// some sign-in methods it is named, so the page offers only those.
func (h *handler) loginURL(ctx context.Context, next, kind, id string) string {
	values := url.Values{"next": {next}}
	if access, err := h.backend.AppAccess(ctx, kind, id); err == nil && len(access.Methods) > 0 {
		values.Set("app", appRef(kind, id))
	}
	return "/login?" + values.Encode()
}

// methodRedirect sends a signed-in user whose sign-in method the application
// does not accept to sign in again. When a passkey is the only accepted
// method, confirming one on the step-up page is enough.
func (h *handler) methodRedirect(next, kind, id string, methods []string) string {
	if len(methods) == 1 && methods[0] == "passkey" {
		return stepUpURL(next, domain.AuthPasskey)
	}
	return "/login?" + url.Values{"next": {next}, "app": {appRef(kind, id)}}.Encode()
}

// loginFilter limits the sign-in page to the methods the application named by
// the "app" parameter accepts. Pages for other requests are unchanged.
func (h *handler) loginFilter(r *http.Request, p page) page {
	kind, id, ok := parseAppRef(r.FormValue("app"))
	if !ok {
		return p
	}
	access, err := h.backend.AppAccess(r.Context(), kind, id)
	if err != nil || len(access.Methods) == 0 {
		return p
	}
	accepted := map[string]bool{}
	password := false
	for _, m := range access.Methods {
		accepted[m] = true
		if m == "password" || strings.HasPrefix(m, "ldap:") || strings.HasPrefix(m, "radius:") {
			password = true
		}
	}
	p.LoginApp, p.LoginAppRef = access.Name, appRef(kind, id)
	p.HidePassword, p.HidePasskey = !password, !accepted["passkey"]
	social := p.SocialSources[:0:0]
	for _, src := range p.SocialSources {
		if accepted["social:"+src.ID] {
			social = append(social, src)
		}
	}
	samlSources := p.SAMLSources[:0:0]
	for _, src := range p.SAMLSources {
		if accepted["saml:"+src.ID] {
			samlSources = append(samlSources, src)
		}
	}
	p.SocialSources, p.SAMLSources = social, samlSources
	return p
}

// methodLabels names sign-in methods for display; methods whose source was
// removed are shown as such so an administrator can clear them.
func methodLabels(all []domain.SignInMethod, ids []string) []string {
	names := map[string]string{}
	for _, m := range all {
		names[m.ID] = m.Label
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if label, ok := names[id]; ok {
			out = append(out, label)
		} else {
			out = append(out, "Removed source ("+id+")")
		}
	}
	return out
}

type methodOption struct {
	ID, Label string
	Checked   bool
}

func methodOptions(all []domain.SignInMethod, selected []string) []methodOption {
	chosen := map[string]bool{}
	for _, id := range selected {
		chosen[id] = true
	}
	out := make([]methodOption, 0, len(all))
	for _, m := range all {
		out = append(out, methodOption{ID: m.ID, Label: m.Label, Checked: chosen[m.ID]})
	}
	return out
}

func (h *handler) accessMethods(w http.ResponseWriter, r *http.Request) {
	h.accessAction(w, r, "Sign-in methods saved", func(session domain.Session, kind, id string) error {
		if err := r.ParseForm(); err != nil {
			return err
		}
		return h.backend.SetAppSignInMethods(r.Context(), session.User.ID, kind, id, r.Form["method"], r.RemoteAddr)
	})
}

// mappingSourceLabel names a claim or attribute mapping's source for display.
func mappingSourceLabel(source string) string {
	switch source {
	case "user_id":
		return "User ID"
	case "username":
		return "Username"
	case "email":
		return "Email"
	case "display_name":
		return "Display name"
	case "is_admin":
		return "Is administrator"
	case "groups":
		return "Group names"
	case "static":
		return "Static value"
	case "ldap_attribute":
		return "Directory attribute (first value)"
	case "ldap_attribute_all":
		return "Directory attribute (all values)"
	case "ldap_dn":
		return "Directory DN"
	}
	return source
}
