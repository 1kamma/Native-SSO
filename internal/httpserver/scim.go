package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"nativesso/internal/domain"
	"nativesso/internal/scim"
	"nativesso/internal/store"
)

func scimError(w http.ResponseWriter, status int, scimType, detail string) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	body := map[string]any{"schemas": []string{scim.SchemaError}, "status": strconv.Itoa(status), "detail": detail}
	if scimType != "" {
		body["scimType"] = scimType
	}
	_ = json.NewEncoder(w).Encode(body)
}

func scimWrite(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (h *handler) scimBase() string { return h.config.Issuer + "/scim/v2" }

// scimFail maps store errors to SCIM status codes.
func (h *handler) scimFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrSCIMNotFound):
		scimError(w, http.StatusNotFound, "", "resource not found")
	case errors.Is(err, store.ErrSCIMConflict):
		scimError(w, http.StatusConflict, "uniqueness", err.Error())
	case errors.Is(err, store.ErrSCIMInvalid):
		scimError(w, http.StatusBadRequest, "invalidValue", err.Error())
	case errors.Is(err, store.ErrSCIMProtected):
		scimError(w, http.StatusForbidden, "", err.Error())
	default:
		h.internalError(w, err)
	}
}

// scimHandler wraps an endpoint with the enable switch, bearer authentication
// and a permission check. Tokens are service-account tokens.
func (h *handler) scimHandler(permission string, fn func(w http.ResponseWriter, r *http.Request, service string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.config.SCIMEnabled {
			http.NotFound(w, r)
			return
		}
		value := r.Header.Get("Authorization")
		if !strings.HasPrefix(value, "Bearer ") {
			w.Header().Set("WWW-Authenticate", "Bearer")
			scimError(w, http.StatusUnauthorized, "", "bearer token required")
			return
		}
		account, permissions, err := h.serviceCredential(r, strings.TrimSpace(strings.TrimPrefix(value, "Bearer ")))
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			scimError(w, http.StatusUnauthorized, "", "invalid token")
			return
		}
		allowed := permission == ""
		for _, p := range permissions {
			if p == permission {
				allowed = true
			}
		}
		if !allowed {
			scimError(w, http.StatusForbidden, "", "the service account lacks the "+permission+" permission")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		fn(w, r.WithContext(store.WithActor(r.Context(), store.Actor{ServiceAccount: true, ServiceAccountPermissions: permissions})), account.ID)
	}
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		scimError(w, http.StatusBadRequest, "invalidSyntax", "unreadable or oversized body")
		return nil, false
	}
	return body, true
}

// pageParams reads startIndex (1-based) and count with RFC 7644 clamping.
func pageParams(r *http.Request) (start, count int) {
	start, count = 1, scim.DefaultPageSize
	if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 1 {
		start = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil {
		count = v
	}
	if count < 0 {
		count = 0
	}
	if count > scim.MaxPageSize {
		count = scim.MaxPageSize
	}
	return
}

func (h *handler) registerSCIM() {
	base := "/scim/v2"
	route := func(pattern, permission string, fn func(http.ResponseWriter, *http.Request, string)) {
		h.mux.HandleFunc(pattern, h.scimHandler(permission, fn))
	}
	route("GET "+base+"/ServiceProviderConfig", "", func(w http.ResponseWriter, r *http.Request, _ string) {
		scimWrite(w, http.StatusOK, map[string]any{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
			"patch":   map[string]bool{"supported": true}, "bulk": map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
			"filter": map[string]any{"supported": true, "maxResults": scim.MaxPageSize}, "changePassword": map[string]bool{"supported": false},
			"sort": map[string]bool{"supported": false}, "etag": map[string]bool{"supported": false},
			"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "Bearer token", "description": "A NativeSSO service-account token", "primary": true}},
		})
	})
	route("GET "+base+"/ResourceTypes", "", func(w http.ResponseWriter, r *http.Request, _ string) {
		list := []map[string]any{
			{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users", "schema": scim.SchemaUser},
			{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": scim.SchemaGroup},
		}
		scimWrite(w, http.StatusOK, map[string]any{"schemas": []string{scim.SchemaList}, "totalResults": 2, "startIndex": 1, "itemsPerPage": 2, "Resources": list})
	})
	route("GET "+base+"/Schemas", "", func(w http.ResponseWriter, r *http.Request, _ string) {
		list := []map[string]any{{"id": scim.SchemaUser, "name": "User"}, {"id": scim.SchemaGroup, "name": "Group"}}
		scimWrite(w, http.StatusOK, map[string]any{"schemas": []string{scim.SchemaList}, "totalResults": 2, "startIndex": 1, "itemsPerPage": 2, "Resources": list})
	})

	route("GET "+base+"/Users", "users.read", func(w http.ResponseWriter, r *http.Request, _ string) {
		field, value, err := scim.ParseFilter(r.URL.Query().Get("filter"))
		if err != nil {
			scimError(w, http.StatusBadRequest, "invalidFilter", err.Error())
			return
		}
		start, count := pageParams(r)
		users, total, err := h.backend.SCIMListUsers(r.Context(), field, value, start, count)
		if err != nil {
			h.scimFail(w, err)
			return
		}
		resources := []map[string]any{}
		for _, u := range users {
			resources = append(resources, scim.UserResource(u, h.scimBase()))
		}
		scimWrite(w, http.StatusOK, map[string]any{"schemas": []string{scim.SchemaList}, "totalResults": total, "startIndex": start, "itemsPerPage": len(resources), "Resources": resources})
	})
	route("GET "+base+"/Users/{id}", "users.read", func(w http.ResponseWriter, r *http.Request, _ string) {
		u, err := h.backend.SCIMGetUser(r.Context(), r.PathValue("id"))
		if err != nil {
			h.scimFail(w, err)
			return
		}
		scimWrite(w, http.StatusOK, scim.UserResource(u, h.scimBase()))
	})
	route("POST "+base+"/Users", "users.write", func(w http.ResponseWriter, r *http.Request, svc string) {
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		ch, err := scim.UserFromJSON(body, true)
		if err != nil {
			scimError(w, http.StatusBadRequest, "invalidSyntax", err.Error())
			return
		}
		u, err := h.backend.SCIMCreateUser(r.Context(), svc, ch)
		if err != nil {
			h.scimFail(w, err)
			return
		}
		w.Header().Set("Location", h.scimBase()+"/Users/"+u.ID)
		scimWrite(w, http.StatusCreated, scim.UserResource(u, h.scimBase()))
	})
	route("PUT "+base+"/Users/{id}", "users.write", func(w http.ResponseWriter, r *http.Request, svc string) {
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		ch, err := scim.UserFromJSON(body, true)
		if err != nil {
			scimError(w, http.StatusBadRequest, "invalidSyntax", err.Error())
			return
		}
		u, err := h.backend.SCIMUpdateUser(r.Context(), svc, r.PathValue("id"), ch)
		if err != nil {
			h.scimFail(w, err)
			return
		}
		scimWrite(w, http.StatusOK, scim.UserResource(u, h.scimBase()))
	})
	route("PATCH "+base+"/Users/{id}", "users.write", func(w http.ResponseWriter, r *http.Request, svc string) {
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		ch, err := scim.UserPatch(body)
		if err != nil {
			scimError(w, http.StatusBadRequest, "invalidSyntax", err.Error())
			return
		}
		u, err := h.backend.SCIMUpdateUser(r.Context(), svc, r.PathValue("id"), ch)
		if err != nil {
			h.scimFail(w, err)
			return
		}
		scimWrite(w, http.StatusOK, scim.UserResource(u, h.scimBase()))
	})
	route("DELETE "+base+"/Users/{id}", "users.write", func(w http.ResponseWriter, r *http.Request, svc string) {
		if err := h.backend.SCIMDeleteUser(r.Context(), svc, r.PathValue("id")); err != nil {
			h.scimFail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	route("GET "+base+"/Groups", "groups.read", func(w http.ResponseWriter, r *http.Request, _ string) {
		field, value, err := scim.ParseFilter(r.URL.Query().Get("filter"))
		if err != nil {
			scimError(w, http.StatusBadRequest, "invalidFilter", err.Error())
			return
		}
		start, count := pageParams(r)
		groups, total, err := h.backend.SCIMListGroups(r.Context(), field, value, start, count)
		if err != nil {
			h.scimFail(w, err)
			return
		}
		resources := []map[string]any{}
		for _, g := range groups {
			resources = append(resources, scim.GroupResource(g, h.scimBase()))
		}
		scimWrite(w, http.StatusOK, map[string]any{"schemas": []string{scim.SchemaList}, "totalResults": total, "startIndex": start, "itemsPerPage": len(resources), "Resources": resources})
	})
	route("GET "+base+"/Groups/{id}", "groups.read", func(w http.ResponseWriter, r *http.Request, _ string) {
		g, err := h.backend.SCIMGetGroup(r.Context(), r.PathValue("id"))
		if err != nil {
			h.scimFail(w, err)
			return
		}
		scimWrite(w, http.StatusOK, scim.GroupResource(g, h.scimBase()))
	})
	groupWrite := func(status int, apply func(r *http.Request, body []byte, svc string) (domain.SCIMGroup, error)) func(http.ResponseWriter, *http.Request, string) {
		return func(w http.ResponseWriter, r *http.Request, svc string) {
			body, ok := readBody(w, r)
			if !ok {
				return
			}
			g, err := apply(r, body, svc)
			if err != nil {
				if errors.Is(err, errScimSyntax) {
					scimError(w, http.StatusBadRequest, "invalidSyntax", err.Error())
					return
				}
				h.scimFail(w, err)
				return
			}
			if status == http.StatusCreated {
				w.Header().Set("Location", h.scimBase()+"/Groups/"+g.ID)
			}
			scimWrite(w, status, scim.GroupResource(g, h.scimBase()))
		}
	}
	route("POST "+base+"/Groups", "groups.write", groupWrite(http.StatusCreated, func(r *http.Request, body []byte, svc string) (domain.SCIMGroup, error) {
		ch, err := scim.GroupFromJSON(body)
		if err != nil {
			return domain.SCIMGroup{}, syntaxErr(err)
		}
		return h.backend.SCIMCreateGroup(r.Context(), svc, ch)
	}))
	route("PUT "+base+"/Groups/{id}", "groups.write", groupWrite(http.StatusOK, func(r *http.Request, body []byte, svc string) (domain.SCIMGroup, error) {
		ch, err := scim.GroupFromJSON(body)
		if err != nil {
			return domain.SCIMGroup{}, syntaxErr(err)
		}
		return h.backend.SCIMUpdateGroup(r.Context(), svc, r.PathValue("id"), ch)
	}))
	route("PATCH "+base+"/Groups/{id}", "groups.write", groupWrite(http.StatusOK, func(r *http.Request, body []byte, svc string) (domain.SCIMGroup, error) {
		ch, err := scim.GroupPatch(body)
		if err != nil {
			return domain.SCIMGroup{}, syntaxErr(err)
		}
		return h.backend.SCIMUpdateGroup(r.Context(), svc, r.PathValue("id"), ch)
	}))
	route("DELETE "+base+"/Groups/{id}", "groups.write", func(w http.ResponseWriter, r *http.Request, svc string) {
		if err := h.backend.SCIMDeleteGroup(r.Context(), svc, r.PathValue("id")); err != nil {
			h.scimFail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

var errScimSyntax = errors.New("invalid syntax")

func syntaxErr(err error) error { return fmt.Errorf("%w: %s", errScimSyntax, err) }
