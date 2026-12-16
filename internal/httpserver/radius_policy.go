package httpserver

import (
	"net/http"
	"sort"

	"nativesso/internal/domain"
	"nativesso/internal/radiusserver"
)

func (h *handler) radiusPolicyData(r *http.Request, session domain.Session) (page, error) {
	attrs, err := h.backend.ListRADIUSReplyAttributes(r.Context())
	if err != nil { return page{}, err }
	clients, err := h.backend.ListRADIUSClients(r.Context())
	if err != nil { return page{}, err }
	groups, err := h.backend.ListGroups(r.Context())
	if err != nil { return page{}, err }
	required, err := h.backend.RADIUSClientRequiredGroups(r.Context())
	names := radiusserver.ReplyAttributeNames()
	sort.Strings(names)
	return page{Title: "RADIUS policy", User: &session.User, CSRF: session.CSRFToken, RadiusAttrs: attrs, RADIUSClients: clients, Groups: groups, RequiredGroups: required, AttrNames: names}, err
}

func (h *handler) radiusPolicy(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	data, err := h.radiusPolicyData(r, session)
	if err != nil { h.internalError(w, err); return }
	h.render(w, "radius_policy.html", data)
}

func (h *handler) radiusPolicyAction(w http.ResponseWriter, r *http.Request, msg string, run func(s domain.Session) error) {
	h.adminAction(w, r, "radius.manage", "radius_policy.html", "/admin/radius/policy", msg, func(s domain.Session) (page, error) { return h.radiusPolicyData(r, s) }, run)
}

func (h *handler) radiusAttributeCreate(w http.ResponseWriter, r *http.Request) {
	h.radiusPolicyAction(w, r, "Attribute added", func(s domain.Session) error {
		return h.backend.CreateRADIUSReplyAttribute(r.Context(), s.User.ID, r.FormValue("client_id"), r.FormValue("group_id"), r.FormValue("name"), r.FormValue("value"), r.RemoteAddr)
	})
}

func (h *handler) radiusAttributeDelete(w http.ResponseWriter, r *http.Request) {
	h.radiusPolicyAction(w, r, "Attribute deleted", func(s domain.Session) error { return h.backend.DeleteRADIUSReplyAttribute(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr) })
}

func (h *handler) radiusClientGroup(w http.ResponseWriter, r *http.Request) {
	h.radiusPolicyAction(w, r, "Client group updated", func(s domain.Session) error {
		return h.backend.SetRADIUSClientRequiredGroup(r.Context(), s.User.ID, r.FormValue("client_id"), r.FormValue("group_id"), r.RemoteAddr)
	})
}

func (h *handler) radiusSessions(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	list, err := h.backend.ListRADIUSSessions(r.Context(), r.URL.Query().Get("active") == "1", 200)
	if err != nil { h.internalError(w, err); return }
	h.render(w, "radius_sessions.html", page{Title: "RADIUS sessions", User: &session.User, CSRF: session.CSRFToken, RadiusSessions: list, Saved: r.URL.Query().Get("active") == "1"})
}
