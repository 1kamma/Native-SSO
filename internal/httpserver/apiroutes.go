package httpserver

import (
	"net/http"
	"strconv"
	"strings"

	"nativesso/internal/domain"
)

type apiRun = func(h *handler, w http.ResponseWriter, r *http.Request, actor string)

var apiRoutes = []apiRoute{
	// Users
	{Method: "GET", Path: "/users", Permission: "users.read", Tag: "Users", Summary: "List users (filter with ?q= on username, email or name)", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		users, err := h.backend.ListUsers(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		if q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q"))); q != "" {
			var kept []domain.User
			for _, u := range users {
				if strings.Contains(strings.ToLower(u.Username+" "+u.Email+" "+u.DisplayName), q) {
					kept = append(kept, u)
				}
			}
			users = kept
		}
		apiList(w, r, len(users), func(from, to int) any {
			out := []map[string]any{}
			for _, u := range users[from:to] {
				out = append(out, apiUser(u))
			}
			return out
		})
	}},
	{Method: "GET", Path: "/users/{id}", Permission: "users.read", Tag: "Users", Summary: "Get a user", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		u, err := h.apiFindUser(r, r.PathValue("id"))
		if err != nil {
			h.apiErr(w, err)
			return
		}
		writeObject(w, http.StatusOK, apiUser(u))
	}},
	{Method: "POST", Path: "/users", Permission: "users.write", Tag: "Users", Summary: "Create a local user", Status: 201, Body: []apiField{
		{"username", "string", "Login name", true}, {"email", "string", "Email address", true}, {"display_name", "string", "Full name (defaults to the username)", false}, {"password", "string", "Initial password", true}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		username, _ := apiString(b, "username")
		email, _ := apiString(b, "email")
		display, _ := apiString(b, "display_name")
		password, _ := apiString(b, "password")
		username, email, display = strings.TrimSpace(username), strings.TrimSpace(email), strings.TrimSpace(display)
		if display == "" {
			display = username
		}
		if username == "" || email == "" || password == "" {
			apiFail(w, http.StatusBadRequest, "invalid_request", "username, email and password are required")
			return
		}
		if err := h.backend.CreateUser(r.Context(), actor, username, email, display, password, r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		users, err := h.backend.ListUsers(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		for _, u := range users {
			if strings.EqualFold(u.Username, username) {
				writeObject(w, http.StatusCreated, apiUser(u))
				return
			}
		}
		writeObject(w, http.StatusCreated, map[string]any{"username": username})
	}},
	{Method: "PATCH", Path: "/users/{id}", Permission: "users.write", Tag: "Users", Summary: "Update a user's email, display name, password or active state", Body: []apiField{
		{"email", "string", "New email address", false}, {"display_name", "string", "New display name", false}, {"password", "string", "New password (ends the user's sessions)", false}, {"active", "boolean", "Enable or disable the account", false}, {"email_verified", "boolean", "Mark the (current) email address verified or not. Changing the address always clears it", false}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		id := r.PathValue("id")
		u, err := h.apiMutableUser(r, id)
		if err != nil {
			h.apiErr(w, err)
			return
		}
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		email, hasEmail := apiString(b, "email")
		display, hasDisplay := apiString(b, "display_name")
		if hasEmail || hasDisplay {
			if !hasEmail {
				email = u.Email
			}
			if !hasDisplay {
				display = u.DisplayName
			}
			if err = h.backend.UpdateUserProfile(r.Context(), actor, id, strings.TrimSpace(email), strings.TrimSpace(display), r.RemoteAddr); err != nil {
				h.apiErr(w, err)
				return
			}
		}
		if password, has := apiString(b, "password"); has {
			if err = h.backend.SetUserPassword(r.Context(), actor, id, password, r.RemoteAddr); err != nil {
				h.apiErr(w, err)
				return
			}
		}
		if active, has := apiBool(b, "active"); has {
			if err = h.backend.SetUserActive(r.Context(), actor, id, active, r.RemoteAddr); err != nil {
				h.apiErr(w, err)
				return
			}
		}
		if verified, has := apiBool(b, "email_verified"); has {
			if err = h.backend.SetUserEmailVerified(r.Context(), actor, id, verified, r.RemoteAddr); err != nil {
				h.apiErr(w, err)
				return
			}
		}
		u, err = h.apiFindUser(r, id)
		if err != nil {
			h.apiErr(w, err)
			return
		}
		writeObject(w, http.StatusOK, apiUser(u))
	}},
	{Method: "DELETE", Path: "/users/{id}", Permission: "users.write", Tag: "Users", Summary: "Deactivate a user (accounts are never hard-deleted)", Status: 204, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if _, err := h.apiMutableUser(r, r.PathValue("id")); err != nil {
			h.apiErr(w, err)
			return
		}
		if err := h.backend.SetUserActive(r.Context(), actor, r.PathValue("id"), false, r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},

	// Groups
	{Method: "GET", Path: "/groups", Permission: "groups.read", Tag: "Groups", Summary: "List groups", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		groups, err := h.backend.ListGroups(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		apiList(w, r, len(groups), func(from, to int) any {
			out := []map[string]any{}
			for _, g := range groups[from:to] {
				out = append(out, apiGroup(g))
			}
			return out
		})
	}},
	{Method: "GET", Path: "/groups/{id}", Permission: "groups.read", Tag: "Groups", Summary: "Get a group with its members and child groups", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		g, err := h.apiFindGroup(r, r.PathValue("id"))
		if err != nil {
			h.apiErr(w, err)
			return
		}
		writeObject(w, http.StatusOK, apiGroup(g))
	}},
	{Method: "POST", Path: "/groups", Permission: "groups.write", Tag: "Groups", Summary: "Create a group", Status: 201, Body: []apiField{{"name", "string", "Group name", true}, {"description", "string", "Description", false}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		name, _ := apiString(b, "name")
		description, _ := apiString(b, "description")
		if strings.TrimSpace(name) == "" {
			apiFail(w, http.StatusBadRequest, "invalid_request", "name is required")
			return
		}
		if err := h.backend.CreateGroup(r.Context(), actor, strings.TrimSpace(name), description, r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		groups, err := h.backend.ListGroups(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		for _, g := range groups {
			if strings.EqualFold(g.Name, strings.TrimSpace(name)) {
				writeObject(w, http.StatusCreated, apiGroup(g))
				return
			}
		}
		writeObject(w, http.StatusCreated, map[string]any{"name": name})
	}},
	{Method: "PUT", Path: "/groups/{id}/members/{user_id}", Permission: "groups.write", Tag: "Groups", Summary: "Add a user to a group", Status: 204, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if _, err := h.apiMutableGroup(r, r.PathValue("id")); err != nil {
			h.apiErr(w, err)
			return
		}
		if err := h.backend.AddGroupMember(r.Context(), actor, r.PathValue("id"), r.PathValue("user_id"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "DELETE", Path: "/groups/{id}/members/{user_id}", Permission: "groups.write", Tag: "Groups", Summary: "Remove a user from a group", Status: 204, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if _, err := h.apiMutableGroup(r, r.PathValue("id")); err != nil {
			h.apiErr(w, err)
			return
		}
		if err := h.backend.RemoveGroupMember(r.Context(), actor, r.PathValue("id"), r.PathValue("user_id"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "PUT", Path: "/groups/{id}/children/{child_id}", Permission: "groups.write", Tag: "Groups", Summary: "Nest a group inside another", Status: 204, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if _, err := h.apiMutableGroup(r, r.PathValue("id")); err != nil {
			h.apiErr(w, err)
			return
		}
		if err := h.backend.AddGroupChild(r.Context(), actor, r.PathValue("id"), r.PathValue("child_id"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "DELETE", Path: "/groups/{id}/children/{child_id}", Permission: "groups.write", Tag: "Groups", Summary: "Remove a nested group", Status: 204, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if _, err := h.apiMutableGroup(r, r.PathValue("id")); err != nil {
			h.apiErr(w, err)
			return
		}
		if err := h.backend.RemoveGroupChild(r.Context(), actor, r.PathValue("id"), r.PathValue("child_id"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},

	// Roles
	{Method: "GET", Path: "/roles", Permission: "roles.manage", Tag: "Roles", Summary: "List roles with their permissions and assignments", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		roles, err := h.backend.ListRoles(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		apiList(w, r, len(roles), func(from, to int) any { return roles[from:to] })
	}},
	{Method: "POST", Path: "/roles", Permission: "roles.manage", Tag: "Roles", Summary: "Create a role", Status: 201, Body: []apiField{{"name", "string", "Role name", true}, {"description", "string", "Description", false}, {"permissions", "array of string", "Permissions such as users.read", true}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		name, _ := apiString(b, "name")
		description, _ := apiString(b, "description")
		if strings.TrimSpace(name) == "" {
			apiFail(w, http.StatusBadRequest, "invalid_request", "name is required")
			return
		}
		if err := h.backend.CreateRole(r.Context(), actor, strings.TrimSpace(name), description, apiStrings(b, "permissions"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		roles, err := h.backend.ListRoles(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		for _, role := range roles {
			if strings.EqualFold(role.Name, strings.TrimSpace(name)) {
				writeObject(w, http.StatusCreated, role)
				return
			}
		}
		writeObject(w, http.StatusCreated, map[string]any{"name": name})
	}},
	{Method: "DELETE", Path: "/roles/{id}", Permission: "roles.manage", Tag: "Roles", Summary: "Delete a role", Status: 204, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if err := h.backend.DeleteRole(r.Context(), actor, r.PathValue("id"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "PUT", Path: "/roles/{id}/assignments", Permission: "roles.manage", Tag: "Roles", Summary: "Assign a role to a user, group or service account", Status: 204, Body: []apiField{{"subject_type", "string", "user, group or service_account", true}, {"subject_id", "string", "ID of the subject", true}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		kind, _ := apiString(b, "subject_type")
		subject, _ := apiString(b, "subject_id")
		if err := h.backend.AssignRole(r.Context(), actor, r.PathValue("id"), kind, subject, r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "DELETE", Path: "/roles/{id}/assignments", Permission: "roles.manage", Tag: "Roles", Summary: "Remove a role assignment", Status: 204, Body: []apiField{{"subject_type", "string", "user, group or service_account", true}, {"subject_id", "string", "ID of the subject", true}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		kind, _ := apiString(b, "subject_type")
		subject, _ := apiString(b, "subject_id")
		if err := h.backend.UnassignRole(r.Context(), actor, r.PathValue("id"), kind, subject, r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},

	// Service accounts
	{Method: "GET", Path: "/service-accounts", Permission: "service-accounts.read", Tag: "Service accounts", Summary: "List service accounts", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		accounts, err := h.backend.ListServiceAccounts(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		apiList(w, r, len(accounts), func(from, to int) any { return accounts[from:to] })
	}},
	{Method: "POST", Path: "/service-accounts", Permission: "service-accounts.write", Tag: "Service accounts", Summary: "Create a service account; the token is returned once", Status: 201, Body: []apiField{{"name", "string", "Account name", true}, {"role_id", "string", "Role to grant", true}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		name, _ := apiString(b, "name")
		role, _ := apiString(b, "role_id")
		account, token, err := h.backend.CreateServiceAccount(r.Context(), actor, strings.TrimSpace(name), role, r.RemoteAddr)
		if err != nil {
			h.apiErr(w, err)
			return
		}
		writeObject(w, http.StatusCreated, map[string]any{"id": account.ID, "name": account.Name, "active": account.Active, "token": token})
	}},
	{Method: "PATCH", Path: "/service-accounts/{id}", Permission: "service-accounts.write", Tag: "Service accounts", Summary: "Enable or disable a service account", Status: 204, Body: []apiField{{"active", "boolean", "Enable or disable", true}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		active, has := apiBool(b, "active")
		if !has {
			apiFail(w, http.StatusBadRequest, "invalid_request", "active is required")
			return
		}
		if err := h.backend.SetServiceAccountActive(r.Context(), actor, r.PathValue("id"), active, r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "DELETE", Path: "/service-accounts/{id}", Permission: "service-accounts.write", Tag: "Service accounts", Summary: "Delete a service account and its token", Status: 204, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if err := h.backend.DeleteServiceAccount(r.Context(), actor, r.PathValue("id"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "POST", Path: "/service-accounts/{id}/token", Permission: "service-accounts.write", Tag: "Service accounts", Summary: "Rotate a service account's token; the new token is returned once", Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		token, err := h.backend.RotateServiceAccountToken(r.Context(), actor, r.PathValue("id"), r.RemoteAddr)
		if err != nil {
			h.apiErr(w, err)
			return
		}
		writeObject(w, http.StatusOK, map[string]any{"token": token})
	}},

	// Applications
	{Method: "GET", Path: "/oidc-clients", Permission: "applications.read", Tag: "Applications", Summary: "List OIDC clients", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		clients, err := h.backend.ListOIDCClients(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		apiList(w, r, len(clients), func(from, to int) any { return clients[from:to] })
	}},
	{Method: "POST", Path: "/oidc-clients", Permission: "applications.write", Tag: "Applications", Summary: "Create an OIDC client; a confidential client's secret is returned once", Status: 201, Body: []apiField{{"name", "string", "Client name", true}, {"redirect_uris", "array of string", "Allowed redirect URIs", true}, {"confidential", "boolean", "Confidential client with a secret", false}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		name, _ := apiString(b, "name")
		confidential, _ := apiBool(b, "confidential")
		client, secret, err := h.backend.CreateOIDCClient(r.Context(), actor, strings.TrimSpace(name), apiStrings(b, "redirect_uris"), confidential, r.RemoteAddr)
		if err != nil {
			h.apiErr(w, err)
			return
		}
		writeObject(w, http.StatusCreated, map[string]any{"client": client, "client_secret": secret})
	}},
	{Method: "POST", Path: "/oidc-clients/{id}/secret", Permission: "applications.write", Tag: "Applications", Summary: "Rotate an OIDC client secret; the new secret is returned once", Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		secret, err := h.backend.RotateOIDCClientSecret(r.Context(), actor, r.PathValue("id"), r.RemoteAddr)
		if err != nil {
			h.apiErr(w, err)
			return
		}
		writeObject(w, http.StatusOK, map[string]any{"client_secret": secret})
	}},
	{Method: "DELETE", Path: "/oidc-clients/{id}", Permission: "applications.write", Tag: "Applications", Summary: "Delete an OIDC client", Status: 204, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if err := h.backend.DeleteOIDCClient(r.Context(), actor, r.PathValue("id"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "GET", Path: "/saml-providers", Permission: "applications.read", Tag: "Applications", Summary: "List SAML service providers", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		providers, err := h.backend.ListSAMLServiceProviders(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		apiList(w, r, len(providers), func(from, to int) any { return providers[from:to] })
	}},
	{Method: "POST", Path: "/saml-providers", Permission: "applications.write", Tag: "Applications", Summary: "Register a SAML service provider", Status: 201, Body: []apiField{{"entity_id", "string", "SP entity ID", true}, {"name", "string", "Display name", true}, {"acs_url", "string", "Assertion consumer service URL", true}, {"name_id_format", "string", "email or persistent (default email)", false}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		entity, _ := apiString(b, "entity_id")
		name, _ := apiString(b, "name")
		acs, _ := apiString(b, "acs_url")
		format, _ := apiString(b, "name_id_format")
		if format == "" {
			format = "email"
		}
		if err := h.backend.CreateSAMLServiceProvider(r.Context(), actor, entity, name, acs, format, r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		sp, err := h.backend.SAMLServiceProviderByEntityID(r.Context(), strings.TrimSpace(entity))
		if err != nil {
			h.apiErr(w, err)
			return
		}
		writeObject(w, http.StatusCreated, sp)
	}},
	{Method: "PATCH", Path: "/saml-providers/{id}", Permission: "applications.write", Tag: "Applications", Summary: "Enable or disable a SAML service provider", Status: 204, Body: []apiField{{"active", "boolean", "Enable or disable", true}}, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		b, ok := apiDecode(w, r)
		if !ok {
			return
		}
		active, has := apiBool(b, "active")
		if !has {
			apiFail(w, http.StatusBadRequest, "invalid_request", "active is required")
			return
		}
		if err := h.backend.SetSAMLServiceProviderActive(r.Context(), actor, r.PathValue("id"), active, r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "DELETE", Path: "/saml-providers/{id}", Permission: "applications.write", Tag: "Applications", Summary: "Delete a SAML service provider", Status: 204, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if err := h.backend.DeleteSAMLServiceProvider(r.Context(), actor, r.PathValue("id"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}},
	{Method: "GET", Path: "/proxy-applications", Permission: "proxy.manage", Tag: "Applications", Summary: "List proxy applications", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		apps, err := h.backend.ListProxyApps(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		apiList(w, r, len(apps), func(from, to int) any { return apps[from:to] })
	}},

	// Operations
	{Method: "GET", Path: "/audit-events", Permission: "audit.read", Tag: "Operations", Summary: "List the latest audit events (?limit up to 500)", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		limit := 100
		if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 {
			limit = n
		}
		events, err := h.backend.ListAuditEvents(r.Context(), limit)
		if err != nil {
			h.apiErr(w, err)
			return
		}
		out := []map[string]any{}
		for _, e := range events {
			out = append(out, map[string]any{"id": e.ID, "occurred_at": e.OccurredAt, "actor": e.ActorUsername, "event": e.EventType, "remote_address": e.RemoteAddress, "details": rawJSON(e.Payload)})
		}
		writeObject(w, http.StatusOK, map[string]any{"total": len(out), "items": out})
	}},
	{Method: "GET", Path: "/tasks", Permission: "tasks.manage", Tag: "Operations", Summary: "List scheduled tasks", Run: func(h *handler, w http.ResponseWriter, r *http.Request, _ string) {
		tasks, err := h.backend.ListScheduledTasks(r.Context())
		if err != nil {
			h.apiErr(w, err)
			return
		}
		apiList(w, r, len(tasks), func(from, to int) any { return tasks[from:to] })
	}},
	{Method: "POST", Path: "/tasks/{name}/run", Permission: "tasks.manage", Tag: "Operations", Summary: "Run a scheduled task now", Status: 202, Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		if err := h.backend.RunScheduledTaskNow(r.Context(), actor, r.PathValue("name"), r.RemoteAddr); err != nil {
			h.apiErr(w, err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}},
}
