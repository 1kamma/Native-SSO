package httpserver

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"nativesso/internal/version"
)

var pathParam = regexp.MustCompile(`\{([a-z_]+)\}`)

// openAPISpec describes /api/v1 as an OpenAPI 3.0 document built from apiRoutes.
func (h *handler) openAPISpec() map[string]any {
	paths := map[string]any{}
	add := func(method, path string, op map[string]any) {
		item, _ := paths[path].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[path] = item
		}
		item[strings.ToLower(method)] = op
	}
	errors := map[string]any{
		"401": map[string]any{"description": "Missing, invalid or disabled token", "content": jsonContent("Error")},
		"403": map[string]any{"description": "The service account lacks the required permission", "content": jsonContent("Error")},
	}
	build := func(route apiRoute) map[string]any {
		status := route.Status
		if status == 0 {
			status = 200
		}
		responses := map[string]any{}
		for k, v := range errors {
			responses[k] = v
		}
		ok := map[string]any{"description": "Success"}
		if status != 204 && status != 202 {
			ok["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}
		}
		responses[strconv.Itoa(status)] = ok
		if route.Method != "GET" {
			responses["400"] = map[string]any{"description": "Invalid request", "content": jsonContent("Error")}
		}
		params := []map[string]any{}
		for _, m := range pathParam.FindAllStringSubmatch(route.Path, -1) {
			params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
			if status != 204 {
				responses["404"] = map[string]any{"description": "Not found", "content": jsonContent("Error")}
			}
		}
		if route.Method == "GET" && !pathParam.MatchString(route.Path) && strings.HasPrefix(route.Summary, "List") {
			params = append(params, map[string]any{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "default": 100, "maximum": 500}})
			if route.Path != "/audit-events" {
				params = append(params, map[string]any{"name": "offset", "in": "query", "schema": map[string]any{"type": "integer", "default": 0}})
			}
		}
		op := map[string]any{"tags": []string{route.Tag}, "summary": route.Summary, "parameters": params, "responses": responses, "security": []map[string][]string{{"bearerAuth": {}}}}
		if route.Permission != "" {
			op["description"] = "Requires the `" + route.Permission + "` permission."
			op["x-required-permission"] = route.Permission
		}
		if len(route.Body) > 0 {
			props, required := map[string]any{}, []string{}
			for _, f := range route.Body {
				schema := map[string]any{"description": f.Description}
				switch f.Type {
				case "boolean":
					schema["type"] = "boolean"
				case "array of string":
					schema["type"], schema["items"] = "array", map[string]any{"type": "string"}
				default:
					schema["type"] = "string"
				}
				props[f.Name] = schema
				if f.Required {
					required = append(required, f.Name)
				}
			}
			body := map[string]any{"type": "object", "properties": props}
			if len(required) > 0 {
				body["required"] = required
			}
			op["requestBody"] = map[string]any{"required": len(required) > 0, "content": map[string]any{"application/json": map[string]any{"schema": body}}}
		}
		return op
	}
	add("GET", "/whoami", map[string]any{"tags": []string{"Session"}, "summary": "Identify the service account behind the token and list its permissions", "responses": map[string]any{"200": map[string]any{"description": "Success", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}}, "401": errors["401"]}, "security": []map[string][]string{{"bearerAuth": {}}}})
	for _, route := range apiRoutes {
		add(route.Method, route.Path, build(route))
	}
	return map[string]any{
		"openapi": "3.0.3",
		"info":    map[string]any{"title": "NativeSSO API", "version": version.String(), "description": "Manage the NativeSSO directory and applications. Authenticate with a service-account token (Authorization: Bearer ...) created under Access > Service accounts, or with a temporary token of your own made under My API access (it acts as you); each endpoint needs the role permission shown on it. Administrator users and administrator groups are read-only over the API. Actions are written to the audit log with the service account recorded in the request details. SCIM 2.0 is served separately under /scim/v2."},
		"servers": []map[string]any{{"url": h.config.Issuer + "/api/v1"}},
		"paths":   paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{"bearerAuth": map[string]any{"type": "http", "scheme": "bearer", "description": "A NativeSSO service-account token"}},
			"schemas":         map[string]any{"Error": map[string]any{"type": "object", "properties": map[string]any{"error": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"}}}},
		},
	}
}

func jsonContent(schema string) map[string]any {
	return map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/" + schema}}}
}

func (h *handler) openAPIDocument(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	writeObject(w, http.StatusOK, h.openAPISpec())
}

const swaggerPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NativeSSO API</title><link rel="stylesheet" href="/static/swagger/swagger-ui.css?v=5352"></head><body><div id="swagger-ui"></div><script src="/static/swagger/swagger-ui-bundle.js?v=5352"></script><script src="/static/swagger/init.js?v=5352"></script></body></html>`

// swaggerUI serves the interactive API reference. Swagger UI sets inline styles, so this page alone allows them.
func (h *handler) swaggerUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(swaggerPage))
}

func (h *handler) swaggerAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	types := map[string]string{"swagger-ui-bundle.js": "text/javascript; charset=utf-8", "swagger-ui.css": "text/css; charset=utf-8", "init.js": "text/javascript; charset=utf-8"}
	ct, ok := types[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := assets.ReadFile("static/swagger/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(data)
}
