package httpserver

import (
	"net/http"
	"strings"

	"nativesso/internal/domain"
)

func (h *handler) permission(r *http.Request, name string) (domain.Session, bool, error) {
	session, ok := currentSession(r)
	if !ok { return domain.Session{}, false, nil }
	allowed, err := h.backend.HasPermission(r.Context(), session.User.ID, name)
	return session, allowed, err
}

func (h *handler) groups(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "groups.read")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	groups, err := h.backend.ListGroups(r.Context())
	if err != nil { h.internalError(w, err); return }
	users, err := h.backend.ListUsers(r.Context())
	if err != nil { h.internalError(w, err); return }
	h.render(w, "groups.html", page{Title: "Groups", User: &session.User, Groups: groups, Users: users, CSRF: session.CSRFToken})
}

func (h *handler) createGroup(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "groups.write")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	err = h.backend.CreateGroup(r.Context(), session.User.ID, r.FormValue("name"), r.FormValue("description"), r.RemoteAddr)
	if err != nil { h.renderGroupsError(w, r, session, err); return }
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) addGroupMember(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "groups.write")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	err = h.backend.AddGroupMember(r.Context(), session.User.ID, r.FormValue("group_id"), r.FormValue("user_id"), r.RemoteAddr)
	if err != nil { h.renderGroupsError(w, r, session, err); return }
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) addGroupChild(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "groups.write")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	err = h.backend.AddGroupChild(r.Context(), session.User.ID, r.FormValue("parent_group_id"), r.FormValue("child_group_id"), r.RemoteAddr)
	if err != nil { h.renderGroupsError(w, r, session, err); return }
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) renderGroupsError(w http.ResponseWriter, r *http.Request, session domain.Session, problem error) {
	groups, _ := h.backend.ListGroups(r.Context())
	users, _ := h.backend.ListUsers(r.Context())
	h.render(w, "groups.html", page{Title: "Groups", User: &session.User, Groups: groups, Users: users, CSRF: session.CSRFToken, Error: problem.Error()})
}

func (h *handler) roles(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "roles.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	data, err := h.rolePage(r, session)
	if err != nil { h.internalError(w, err); return }
	h.render(w, "roles.html", data)
}

func (h *handler) createRole(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "roles.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	err = h.backend.CreateRole(r.Context(), session.User.ID, r.FormValue("name"), r.FormValue("description"), r.Form["permissions"], r.RemoteAddr)
	if err != nil { data, _ := h.rolePage(r, session); data.Error = err.Error(); h.render(w, "roles.html", data); return }
	http.Redirect(w, r, "/admin/roles", http.StatusSeeOther)
}

func (h *handler) assignRole(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "roles.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	err = h.backend.AssignRole(r.Context(), session.User.ID, r.FormValue("role_id"), r.FormValue("subject_type"), r.FormValue("subject_id"), r.RemoteAddr)
	if err != nil { data, _ := h.rolePage(r, session); data.Error = err.Error(); h.render(w, "roles.html", data); return }
	http.Redirect(w, r, "/admin/roles", http.StatusSeeOther)
}

func (h *handler) rolePage(r *http.Request, session domain.Session) (page, error) {
	roles, err := h.backend.ListRoles(r.Context()); if err != nil { return page{}, err }
	users, err := h.backend.ListUsers(r.Context()); if err != nil { return page{}, err }
	groups, err := h.backend.ListGroups(r.Context()); if err != nil { return page{}, err }
	accounts, err := h.backend.ListServiceAccounts(r.Context()); if err != nil { return page{}, err }
	return page{Title: "Roles", User: &session.User, Roles: roles, Users: users, Groups: groups, ServiceAccounts: accounts, CSRF: session.CSRFToken}, nil
}

func (h *handler) serviceAccounts(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "service-accounts.read")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	data, err := h.serviceAccountPage(r, session)
	if err != nil { h.internalError(w, err); return }
	h.render(w, "service_accounts.html", data)
}

func (h *handler) createServiceAccount(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "service-accounts.write")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	account, token, err := h.backend.CreateServiceAccount(r.Context(), session.User.ID, r.FormValue("name"), r.FormValue("role_id"), r.RemoteAddr)
	data, pageErr := h.serviceAccountPage(r, session)
	if pageErr != nil { h.internalError(w, pageErr); return }
	if err != nil { data.Error = err.Error() } else { data.ServiceAccount, data.ServiceToken = &account, token }
	h.render(w, "service_accounts.html", data)
}

func (h *handler) serviceAccountPage(r *http.Request, session domain.Session) (page, error) {
	accounts, err := h.backend.ListServiceAccounts(r.Context()); if err != nil { return page{}, err }
	roles, err := h.backend.ListRoles(r.Context()); if err != nil { return page{}, err }
	return page{Title: "Service accounts", User: &session.User, ServiceAccounts: accounts, Roles: roles, CSRF: session.CSRFToken}, nil
}

func (h *handler) auditEvents(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "audit.read")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	events, err := h.backend.ListAuditEvents(r.Context(), 200)
	if err != nil { h.internalError(w, err); return }
	h.render(w, "audit.html", page{Title: "Audit events", User: &session.User, AuditEvents: events, CSRF: session.CSRFToken})
}

func (h *handler) apiWhoAmI(w http.ResponseWriter, r *http.Request) {
	value := r.Header.Get("Authorization")
	if !strings.HasPrefix(value, "Bearer ") { oauthError(w, http.StatusUnauthorized, "invalid_token", "service bearer token is required"); return }
	account, permissions, err := h.backend.ServiceAccountByToken(r.Context(), strings.TrimSpace(strings.TrimPrefix(value, "Bearer ")))
	if err != nil { oauthError(w, http.StatusUnauthorized, "invalid_token", "service token is invalid"); return }
	writeObject(w, http.StatusOK, map[string]any{"id": account.ID, "name": account.Name, "type": "service_account", "permissions": permissions})
}

func (h *handler) rejectAdmin(w http.ResponseWriter, r *http.Request, session domain.Session) {
	if session.User.ID == "" { http.Redirect(w, r, "/login", http.StatusSeeOther); return }
	http.Error(w, "forbidden", http.StatusForbidden)
}
