package httpserver

import (
	"net/http"
	"net/url"

	"nativesso/internal/debugtrace"
)

// sourceKinds are the kinds of identity source that have a debug trace, with where their page is.
var sourceKinds = map[string]struct{ label, back, backLabel string }{
	"ldap":   {"LDAP directory", "/admin/sources", "Sources"},
	"radius": {"RADIUS server", "/admin/sources", "Sources"},
	"scim":   {"SCIM source", "/admin/scim", "SCIM"},
	"social": {"social sign-in source", "/admin/social", "Social sources"},
	"saml":   {"SAML sign-in source", "/admin/saml/sources", "SAML sources"},
}

// sourceDebugView describes the debug page of one source. The name is looked up where a lookup exists.
func (h *handler) sourceDebugView(r *http.Request, kind, id string) (debugView, bool) {
	info, ok := sourceKinds[kind]
	if !ok || id == "" || len(id) > 100 {
		return debugView{}, false
	}
	name := id
	switch kind {
	case "ldap":
		if source, err := h.backend.LDAPSource(r.Context(), id); err == nil && source.Name != "" {
			name = source.Name
		}
	case "radius":
		if source, err := h.backend.RADIUSSource(r.Context(), id); err == nil && source.Name != "" {
			name = source.Name
		}
	}
	return debugView{
		Title: "Debug: " + name, Eyebrow: info.label, Category: debugtrace.CategorySource, Subject: id, Action: "/admin/debug/source",
		Hidden:  map[string]string{"kind": kind, "id": id},
		Intro:   "While recording is on, every connection NativeSSO makes for this source is traced in full: what was sent, what came back, how long it took, and the exact error. The test and inspect buttons also show the real error instead of a general one. Passwords, shared secrets, tokens and authorization headers are never shown.",
		Warning: "A trace can contain users' names, email addresses and group memberships. Turn it on only while you investigate. Only administrators can see this page; events are kept for at most four hours.",
		BackURL: info.back, BackLabel: info.backLabel,
	}, true
}

func (h *handler) sourceDebugPage(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, false)
	if !ok {
		return
	}
	view, found := h.sourceDebugView(r, r.URL.Query().Get("kind"), r.URL.Query().Get("id"))
	if !found {
		http.NotFound(w, r)
		return
	}
	h.debugPage(w, r, session, view)
}

func (h *handler) sourceDebugControl(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, true)
	if !ok {
		return
	}
	kind, id := r.FormValue("kind"), r.FormValue("id")
	if _, found := h.sourceDebugView(r, kind, id); !found {
		http.NotFound(w, r)
		return
	}
	h.debugControl(w, r, session, debugtrace.CategorySource, id, "/admin/debug/source?kind="+kind+"&id="+url.QueryEscape(id))
}
