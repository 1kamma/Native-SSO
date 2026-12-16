package httpserver

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"nativesso/internal/domain"
	"nativesso/internal/store"
)

// The REST API lives under /api/v1. It authenticates with a service-account
// bearer token and checks the same role permissions the admin pages use. Every
// route is declared once in apiRoutes, which also feeds the OpenAPI document.

type apiField struct {
	Name, Type, Description string
	Required                bool
}

type apiRoute struct {
	Method, Path, Permission, Tag, Summary string
	Status                                 int
	Body                                   []apiField
	Run                                    func(h *handler, w http.ResponseWriter, r *http.Request, actor string)
}

type apiProblem struct {
	Status  int
	Code    string
	Message string
}

func (p apiProblem) Error() string { return p.Message }

func apiFail(w http.ResponseWriter, status int, code, message string) {
	writeObject(w, status, map[string]string{"error": code, "message": message})
}

// apiErr turns a store error into a client error. The store's messages are written for administrators, so they are passed on.
func (h *handler) apiErr(w http.ResponseWriter, err error) {
	var p apiProblem
	switch {
	case errors.As(err, &p): apiFail(w, p.Status, p.Code, p.Message)
	case strings.Contains(err.Error(), "not found"): apiFail(w, http.StatusNotFound, "not_found", err.Error())
	case strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "already"): apiFail(w, http.StatusConflict, "conflict", "the resource already exists")
	default: apiFail(w, http.StatusBadRequest, "invalid_request", err.Error())
	}
}

func (h *handler) apiHandler(route apiRoute) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		value := r.Header.Get("Authorization")
		if !strings.HasPrefix(value, "Bearer ") { w.Header().Set("WWW-Authenticate", "Bearer"); apiFail(w, http.StatusUnauthorized, "unauthorized", "a service-account bearer token is required"); return }
		account, permissions, err := h.backend.ServiceAccountByToken(r.Context(), strings.TrimSpace(strings.TrimPrefix(value, "Bearer ")))
		if err != nil { w.Header().Set("WWW-Authenticate", "Bearer"); apiFail(w, http.StatusUnauthorized, "unauthorized", "the token is invalid or the account is disabled"); return }
		allowed := route.Permission == ""
		for _, p := range permissions { if p == route.Permission { allowed = true } }
		if !allowed { apiFail(w, http.StatusForbidden, "forbidden", "the service account lacks the "+route.Permission+" permission"); return }
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		// Audit events record a user as their actor, so a service account is named in the request details instead.
		meta := map[string]string{}
		if existing, ok := store.RequestMetaFrom(r.Context()); ok { for k, v := range existing { meta[k] = v } }
		meta["service_account"], meta["service_account_name"] = account.ID, account.Name
		r = r.WithContext(store.WithRequestMeta(r.Context(), meta))
		route.Run(h, w, r, "")
	}
}

// apiDecode reads a JSON body into a map; unknown fields are ignored.
func apiDecode(w http.ResponseWriter, r *http.Request) (map[string]json.RawMessage, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil { apiFail(w, http.StatusRequestEntityTooLarge, "too_large", "unreadable or oversized body"); return nil, false }
	out := map[string]json.RawMessage{}
	if len(strings.TrimSpace(string(body))) == 0 { return out, true }
	if err = json.Unmarshal(body, &out); err != nil { apiFail(w, http.StatusBadRequest, "invalid_json", "the body must be a JSON object"); return nil, false }
	return out, true
}

func apiString(m map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := m[key]
	if !ok { return "", false }
	var s string
	if json.Unmarshal(raw, &s) != nil { return "", false }
	return s, true
}

func apiBool(m map[string]json.RawMessage, key string) (value, present bool) {
	raw, ok := m[key]
	if !ok { return false, false }
	if json.Unmarshal(raw, &value) != nil { return false, false }
	return value, true
}

func apiStrings(m map[string]json.RawMessage, key string) []string {
	var out []string
	if raw, ok := m[key]; ok { _ = json.Unmarshal(raw, &out) }
	return out
}

// apiPage applies limit (default 100, max 500) and offset query parameters to a result of n items.
func apiPage(r *http.Request, n int) (from, to int) {
	limit, offset := 100, 0
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 { limit = v }
	if limit > 500 { limit = 500 }
	if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v > 0 { offset = v }
	if offset > n { offset = n }
	to = offset + limit
	if to > n { to = n }
	return offset, to
}

func apiList(w http.ResponseWriter, r *http.Request, total int, items func(from, to int) any) {
	from, to := apiPage(r, total)
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	writeObject(w, http.StatusOK, map[string]any{"total": total, "offset": from, "items": items(from, to)})
}

func apiUser(u domain.User) map[string]any {
	return map[string]any{"id": u.ID, "username": u.Username, "email": u.Email, "display_name": u.DisplayName, "active": u.Active, "admin": u.IsAdmin || u.AdminViaGroup, "created_at": u.CreatedAt}
}

func (h *handler) apiFindUser(r *http.Request, id string) (domain.User, error) {
	users, err := h.backend.ListUsers(r.Context())
	if err != nil { return domain.User{}, err }
	for _, u := range users { if u.ID == id { return u, nil } }
	return domain.User{}, apiProblem{http.StatusNotFound, "not_found", "user not found"}
}

// apiMutableUser finds a user the API may change: administrators are managed in the console only, as over SCIM.
func (h *handler) apiMutableUser(r *http.Request, id string) (domain.User, error) {
	u, err := h.apiFindUser(r, id)
	if err != nil { return u, err }
	if u.IsAdmin || u.AdminViaGroup { return u, apiProblem{http.StatusForbidden, "protected", "administrator accounts cannot be changed over the API"} }
	return u, nil
}

func (h *handler) apiFindGroup(r *http.Request, id string) (domain.Group, error) {
	groups, err := h.backend.ListGroups(r.Context())
	if err != nil { return domain.Group{}, err }
	for _, g := range groups { if g.ID == id { return g, nil } }
	return domain.Group{}, apiProblem{http.StatusNotFound, "not_found", "group not found"}
}

func apiGroup(g domain.Group) map[string]any {
	return map[string]any{"id": g.ID, "name": g.Name, "description": g.Description, "member_count": g.MemberCount, "child_count": g.ChildCount, "members": g.Members, "children": g.Children, "grants_admin": g.AdminGroup, "created_at": g.CreatedAt}
}

// apiMutableGroup refuses groups that make their members administrators.
func (h *handler) apiMutableGroup(r *http.Request, id string) (domain.Group, error) {
	g, err := h.apiFindGroup(r, id)
	if err != nil { return g, err }
	if g.AdminGroup { return g, apiProblem{http.StatusForbidden, "protected", "administrator groups cannot be changed over the API"} }
	return g, nil
}

func (h *handler) registerAPI() {
	h.mux.HandleFunc("GET /api/v1/whoami", h.apiHandler(apiRoute{Run: func(h *handler, w http.ResponseWriter, r *http.Request, actor string) {
		account, permissions, err := h.backend.ServiceAccountByToken(r.Context(), strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
		if err != nil { h.apiErr(w, err); return }
		writeObject(w, http.StatusOK, map[string]any{"id": account.ID, "name": account.Name, "type": "service_account", "permissions": permissions})
	}}))
	for _, route := range apiRoutes {
		h.mux.HandleFunc(route.Method+" /api/v1"+route.Path, h.apiHandler(route))
	}
	h.mux.HandleFunc("GET /api/v1/openapi.json", h.openAPIDocument)
	h.mux.HandleFunc("GET /api/docs", h.swaggerUI)
	h.mux.HandleFunc("GET /static/swagger/{file}", h.swaggerAsset)
}

// rawJSON embeds a stored JSON payload as-is, falling back to a string.
func rawJSON(s string) any {
	var v any
	if json.Unmarshal([]byte(s), &v) == nil { return v }
	return s
}
