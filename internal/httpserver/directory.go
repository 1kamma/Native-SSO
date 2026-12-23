package httpserver

import (
	"fmt"
	"net/http"
	"strings"

	"nativesso/internal/domain"
)

func (h *handler) permission(r *http.Request, name string) (domain.Session, bool, error) {
	session, ok := currentSession(r)
	if !ok {
		return domain.Session{}, false, nil
	}
	allowed, err := h.backend.HasPermission(r.Context(), session.User.ID, name)
	return session, allowed, err
}

// scoped resolves the caller's scope for a permission on a resource kind.
func (h *handler) scoped(r *http.Request, permission, kind string) (domain.Session, domain.Scope, error) {
	session, ok := currentSession(r)
	if !ok {
		return domain.Session{}, domain.Scope{}, nil
	}
	scope, err := h.backend.ScopeFor(r.Context(), session.User.ID, permission, kind)
	return session, scope, err
}

// visibleGroups lists the groups the caller may read.
func (h *handler) visibleGroups(r *http.Request, scope domain.Scope) ([]domain.Group, []domain.User, error) {
	groups, err := h.backend.ListGroups(r.Context())
	if err != nil {
		return nil, nil, err
	}
	if !scope.All {
		visible := groups[:0:0]
		for _, group := range groups {
			if scope.Allows(group.ID) {
				visible = append(visible, group)
			}
		}
		groups = visible
	}
	// Users are listed for callers who can manage at least one group, so they can pick members.
	session, _ := currentSession(r)
	writable, err := h.backend.ScopeFor(r.Context(), session.User.ID, "groups.write", "group")
	if err != nil || !writable.Any() {
		return groups, nil, err
	}
	users, err := h.backend.ListUsers(r.Context())
	return groups, users, err
}

func (h *handler) groups(w http.ResponseWriter, r *http.Request) {
	session, scope, err := h.scoped(r, "groups.read", "group")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !scope.Any() {
		h.rejectAdmin(w, r, session)
		return
	}
	groups, users, err := h.visibleGroups(r, scope)
	if err != nil {
		h.internalError(w, err)
		return
	}
	canGrant, _ := h.backend.IsEffectiveAdmin(r.Context(), session.User.ID)
	h.render(w, "groups.html", page{Title: "Groups", User: &session.User, Groups: groups, Users: users, CSRF: session.CSRFToken, CanGrantAdmin: canGrant, CreateSources: h.creatableSources(r.Context(), false)})
}

func (h *handler) createGroup(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "groups.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if sourceID := r.FormValue("directory"); sourceID != "" {
		gid, gidErr := optionalInt(r.FormValue("gid_number"), "GID number")
		err = gidErr
		if err == nil {
			err = h.backend.CreateLDAPGroup(r.Context(), session.User.ID, sourceID, domain.LDAPNewGroup{Name: r.FormValue("name"), Description: r.FormValue("description"), Kind: r.FormValue("group_kind"), GIDNumber: gid, ExtraAttrs: r.FormValue("extra_attrs")}, r.RemoteAddr)
		}
	} else {
		err = h.backend.CreateGroup(r.Context(), session.User.ID, r.FormValue("name"), r.FormValue("description"), r.RemoteAddr)
	}
	if err != nil {
		h.renderGroupsError(w, r, session, err)
		return
	}
	h.flash(w, "Group created")
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) addGroupMember(w http.ResponseWriter, r *http.Request) {
	session, scope, err := h.scoped(r, "groups.write", "group")
	if err != nil {
		h.internalError(w, err)
		return
	}
	allowed := scope.Allows(r.FormValue("group_id"))
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !h.guardAdminGroup(w, r, session, r.FormValue("group_id")) {
		return
	}
	err = h.backend.AddGroupMember(r.Context(), session.User.ID, r.FormValue("group_id"), r.FormValue("user_id"), r.RemoteAddr)
	if err != nil {
		h.renderGroupsError(w, r, session, err)
		return
	}
	h.flash(w, "Member added")
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) addGroupChild(w http.ResponseWriter, r *http.Request) {
	session, scope, err := h.scoped(r, "groups.write", "group")
	if err != nil {
		h.internalError(w, err)
		return
	}
	// Both ends must be writable so a scoped admin cannot pull outside groups in or push groups out.
	allowed := scope.Allows(r.FormValue("parent_group_id")) && scope.Allows(r.FormValue("child_group_id"))
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !h.guardAdminGroup(w, r, session, r.FormValue("parent_group_id")) {
		return
	}
	err = h.backend.AddGroupChild(r.Context(), session.User.ID, r.FormValue("parent_group_id"), r.FormValue("child_group_id"), r.RemoteAddr)
	if err != nil {
		h.renderGroupsError(w, r, session, err)
		return
	}
	h.flash(w, "Subgroup added")
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) renderGroupsError(w http.ResponseWriter, r *http.Request, session domain.Session, problem error) {
	scope, _ := h.backend.ScopeFor(r.Context(), session.User.ID, "groups.read", "group")
	groups, users, _ := h.visibleGroups(r, scope)
	canGrant, _ := h.backend.IsEffectiveAdmin(r.Context(), session.User.ID)
	h.render(w, "groups.html", page{Title: "Groups", User: &session.User, Groups: groups, Users: users, CSRF: session.CSRFToken, Error: problem.Error(), CanGrantAdmin: canGrant, CreateSources: h.creatableSources(r.Context(), false)})
}

func (h *handler) roles(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "roles.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.rolePage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "roles.html", data)
}

func (h *handler) createRole(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "roles.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	err = h.backend.CreateRole(r.Context(), session.User.ID, r.FormValue("name"), r.FormValue("description"), r.Form["permissions"], r.RemoteAddr)
	if err != nil {
		data, _ := h.rolePage(r, session)
		data.Error = err.Error()
		h.render(w, "roles.html", data)
		return
	}
	h.flash(w, "Role created")
	http.Redirect(w, r, "/admin/roles", http.StatusSeeOther)
}

func (h *handler) assignRole(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "roles.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	err = h.backend.AssignRole(r.Context(), session.User.ID, r.FormValue("role_id"), r.FormValue("subject_type"), r.FormValue("subject_id"), r.RemoteAddr)
	if err != nil {
		data, _ := h.rolePage(r, session)
		data.Error = err.Error()
		h.render(w, "roles.html", data)
		return
	}
	h.flash(w, "Role assigned")
	http.Redirect(w, r, "/admin/roles", http.StatusSeeOther)
}

func (h *handler) rolePage(r *http.Request, session domain.Session) (page, error) {
	roles, err := h.backend.ListRoles(r.Context())
	if err != nil {
		return page{}, err
	}
	users, err := h.backend.ListUsers(r.Context())
	if err != nil {
		return page{}, err
	}
	groups, err := h.backend.ListGroups(r.Context())
	if err != nil {
		return page{}, err
	}
	accounts, err := h.backend.ListServiceAccounts(r.Context())
	if err != nil {
		return page{}, err
	}
	clients, err := h.backend.ListOIDCClients(r.Context())
	if err != nil {
		return page{}, err
	}
	return page{Title: "Roles", User: &session.User, Roles: roles, Users: users, Groups: groups, ServiceAccounts: accounts, Clients: clients, CSRF: session.CSRFToken}, nil
}

func (h *handler) serviceAccounts(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "service-accounts.read")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.serviceAccountPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "service_accounts.html", data)
}

func (h *handler) createServiceAccount(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "service-accounts.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	account, token, err := h.createAPIKey(r, session, strings.TrimSpace(r.FormValue("name")), r.FormValue("role_id"), r.Form["permissions"])
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
	}
	data, pageErr := h.serviceAccountPage(r, session)
	if pageErr != nil {
		h.internalError(w, pageErr)
		return
	}
	if err != nil {
		data.Error = err.Error()
	} else {
		data.ServiceAccount, data.ServiceToken = &account, token
	}
	h.render(w, "service_accounts.html", data)
}

// createAPIKey creates a service account and its token. When permissions are
// ticked instead of an existing role, a dedicated role holding them is created
// first and removed again if the account cannot be created.
func (h *handler) createAPIKey(r *http.Request, session domain.Session, name, roleID string, permissions []string) (domain.ServiceAccount, string, error) {
	ctx, actor := r.Context(), session.User.ID
	if roleID != "" && len(permissions) > 0 {
		return domain.ServiceAccount{}, "", fmt.Errorf("choose either an existing role or permissions, not both")
	}
	if roleID != "" || len(permissions) == 0 {
		return h.backend.CreateServiceAccount(ctx, actor, name, roleID, r.RemoteAddr)
	}
	if name == "" {
		return domain.ServiceAccount{}, "", fmt.Errorf("a name is required")
	}
	roleName := "API key: " + name
	if err := h.backend.CreateRole(ctx, actor, roleName, "Created with the API key "+name, permissions, r.RemoteAddr); err != nil {
		return domain.ServiceAccount{}, "", fmt.Errorf("create the key's role: %w", err)
	}
	roles, err := h.backend.ListRoles(ctx)
	if err != nil {
		return domain.ServiceAccount{}, "", err
	}
	for _, role := range roles {
		if role.Name != roleName {
			continue
		}
		account, token, err := h.backend.CreateServiceAccount(ctx, actor, name, role.ID, r.RemoteAddr)
		if err != nil {
			_ = h.backend.DeleteRole(ctx, actor, role.ID, r.RemoteAddr)
			return domain.ServiceAccount{}, "", err
		}
		return account, token, nil
	}
	return domain.ServiceAccount{}, "", fmt.Errorf("the key's role was not found after creating it")
}

func (h *handler) serviceAccountPage(r *http.Request, session domain.Session) (page, error) {
	accounts, err := h.backend.ListServiceAccounts(r.Context())
	if err != nil {
		return page{}, err
	}
	roles, err := h.backend.ListRoles(r.Context())
	if err != nil {
		return page{}, err
	}
	return page{Title: "Service accounts", User: &session.User, ServiceAccounts: accounts, Roles: roles, CSRF: session.CSRFToken}, nil
}

func (h *handler) auditEvents(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "audit.read")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	events, err := h.backend.ListAuditEvents(r.Context(), 200)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "audit.html", page{Title: "Audit events", User: &session.User, AuditEvents: events, CSRF: session.CSRFToken})
}

func (h *handler) apiWhoAmI(w http.ResponseWriter, r *http.Request) {
	value := r.Header.Get("Authorization")
	if !strings.HasPrefix(value, "Bearer ") {
		oauthError(w, http.StatusUnauthorized, "invalid_token", "service bearer token is required")
		return
	}
	account, permissions, err := h.serviceCredential(r, strings.TrimSpace(strings.TrimPrefix(value, "Bearer ")))
	if err != nil {
		oauthError(w, http.StatusUnauthorized, "invalid_token", "service token is invalid")
		return
	}
	writeObject(w, http.StatusOK, map[string]any{"id": account.ID, "name": account.Name, "type": "service_account", "permissions": permissions})
}

func (h *handler) rejectAdmin(w http.ResponseWriter, r *http.Request, session domain.Session) {
	if session.User.ID == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// A signed-in person who opens an administration page they may not use is sent to
	// their own home (the self-management screen, or the admin area they do have)
	// instead of a bare error. Changes (POST) are still refused outright.
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if home := h.adminLanding(r.Context(), session.User.ID); home != r.URL.Path {
			http.Redirect(w, r, home, http.StatusSeeOther)
			return
		}
	}
	http.Error(w, "forbidden", http.StatusForbidden)
}

func (h *handler) removeGroupMember(w http.ResponseWriter, r *http.Request) {
	session, scope, err := h.scoped(r, "groups.write", "group")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !scope.Allows(r.FormValue("group_id")) || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !h.guardAdminGroup(w, r, session, r.FormValue("group_id")) {
		return
	}
	if err = h.backend.RemoveGroupMember(r.Context(), session.User.ID, r.FormValue("group_id"), r.FormValue("user_id"), r.RemoteAddr); err != nil {
		h.renderGroupsError(w, r, session, err)
		return
	}
	h.flash(w, "Member removed")
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) removeGroupChild(w http.ResponseWriter, r *http.Request) {
	session, scope, err := h.scoped(r, "groups.write", "group")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !(scope.Allows(r.FormValue("parent_group_id")) && scope.Allows(r.FormValue("child_group_id"))) || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !h.guardAdminGroup(w, r, session, r.FormValue("parent_group_id")) {
		return
	}
	if err = h.backend.RemoveGroupChild(r.Context(), session.User.ID, r.FormValue("parent_group_id"), r.FormValue("child_group_id"), r.RemoteAddr); err != nil {
		h.renderGroupsError(w, r, session, err)
		return
	}
	h.flash(w, "Subgroup removed")
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}

func (h *handler) roleAction(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session) error) {
	session, allowed, err := h.permission(r, "roles.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err = run(session); err != nil {
		data, _ := h.rolePage(r, session)
		data.Error = err.Error()
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "roles.html", data)
		return
	}
	h.flash(w, msg)
	http.Redirect(w, r, "/admin/roles", http.StatusSeeOther)
}

func (h *handler) deleteRole(w http.ResponseWriter, r *http.Request) {
	h.roleAction(w, r, "Role deleted", func(session domain.Session) error {
		return h.backend.DeleteRole(r.Context(), session.User.ID, r.FormValue("role_id"), r.RemoteAddr)
	})
}

func (h *handler) unassignRole(w http.ResponseWriter, r *http.Request) {
	h.roleAction(w, r, "Role unassigned", func(session domain.Session) error {
		return h.backend.UnassignRole(r.Context(), session.User.ID, r.FormValue("role_id"), r.FormValue("subject_type"), r.FormValue("subject_id"), r.RemoteAddr)
	})
}

func (h *handler) serviceAccountAction(w http.ResponseWriter, r *http.Request, run func(session domain.Session) (string, error)) {
	session, allowed, err := h.permission(r, "service-accounts.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	token, runErr := run(session)
	if runErr == nil && token == "" {
		h.flash(w, "Account status updated")
		http.Redirect(w, r, "/admin/service-accounts", http.StatusSeeOther)
		return
	}
	data, pageErr := h.serviceAccountPage(r, session)
	if pageErr != nil {
		h.internalError(w, pageErr)
		return
	}
	if runErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		data.Error = runErr.Error()
	} else {
		for i := range data.ServiceAccounts {
			if data.ServiceAccounts[i].ID == r.FormValue("service_account_id") {
				data.ServiceAccount = &data.ServiceAccounts[i]
			}
		}
		data.ServiceToken = token
	}
	h.render(w, "service_accounts.html", data)
}

func (h *handler) setServiceAccountStatus(w http.ResponseWriter, r *http.Request) {
	h.serviceAccountAction(w, r, func(session domain.Session) (string, error) {
		return "", h.backend.SetServiceAccountActive(r.Context(), session.User.ID, r.FormValue("service_account_id"), r.FormValue("active") == "true", r.RemoteAddr)
	})
}

// deleteServiceAccount removes a service account for good. Having none is a normal state: a signed-in
// administrator can always reach the API with a temporary token of their own (/account/api).
func (h *handler) deleteServiceAccount(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "service-accounts.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err = h.backend.DeleteServiceAccount(r.Context(), session.User.ID, r.FormValue("service_account_id"), r.RemoteAddr); err != nil {
		data, pageErr := h.serviceAccountPage(r, session)
		if pageErr != nil {
			h.internalError(w, pageErr)
			return
		}
		data.Error = err.Error()
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "service_accounts.html", data)
		return
	}
	h.flash(w, "Service account deleted")
	http.Redirect(w, r, "/admin/service-accounts", http.StatusSeeOther)
}

func (h *handler) rotateServiceAccountToken(w http.ResponseWriter, r *http.Request) {
	h.serviceAccountAction(w, r, func(session domain.Session) (string, error) {
		return h.backend.RotateServiceAccountToken(r.Context(), session.User.ID, r.FormValue("service_account_id"), r.RemoteAddr)
	})
}

// guardAdminGroup refuses changes to a group that confers administrator rights
// unless the caller is an administrator; otherwise groups.write would be a way
// to promote oneself.
func (h *handler) guardAdminGroup(w http.ResponseWriter, r *http.Request, session domain.Session, groupIDs ...string) bool {
	for _, id := range groupIDs {
		grants, err := h.backend.GroupGrantsAdmin(r.Context(), id)
		if err != nil {
			h.internalError(w, err)
			return false
		}
		if !grants {
			continue
		}
		if ok, aerr := h.backend.IsEffectiveAdmin(r.Context(), session.User.ID); aerr != nil {
			h.internalError(w, aerr)
			return false
		} else if !ok {
			http.Error(w, "this group grants administrator rights; only administrators may change it", http.StatusForbidden)
			return false
		}
	}
	return true
}

func (h *handler) setGroupAdmin(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "groups.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if ok, aerr := h.backend.IsEffectiveAdmin(r.Context(), session.User.ID); aerr != nil {
		h.internalError(w, aerr)
		return
	} else if !ok {
		http.Error(w, "only administrators can designate administrator groups", http.StatusForbidden)
		return
	}
	if err = h.backend.SetGroupAdmin(r.Context(), session.User.ID, r.FormValue("group_id"), r.FormValue("admin") == "true", r.RemoteAddr); err != nil {
		h.renderGroupsError(w, r, session, err)
		return
	}
	h.flash(w, "Group updated")
	http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
}
