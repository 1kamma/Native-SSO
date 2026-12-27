package httpserver

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/debugtrace"
)

// oidcTrace records, while the OpenID Connect message log is on, each request to an OpenID Connect endpoint and how
// NativeSSO answered it. Authorization codes, tokens, client secrets, passwords and cookies are replaced with
// "[redacted]" before anything is stored, and the claims of an ID token are shown decoded.
func (h *handler) oidcTrace(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !debugtrace.Active(debugtrace.CategoryOIDC, "") {
			next(w, r)
			return
		}
		started := time.Now()
		_ = r.ParseForm()
		request := describeOIDCRequest(r)
		tw := &traceWriter{ResponseWriter: w, all: true, limit: 16 << 10}
		next(tw, r)
		status := tw.status
		if status == 0 {
			status = http.StatusOK
		}
		event := strings.TrimPrefix(r.URL.Path, "/oauth2/") + " (" + r.Method + ")"
		if grant := r.Form.Get("grant_type"); grant != "" {
			event = strings.TrimPrefix(r.URL.Path, "/oauth2/") + " (" + grant + ")"
		}
		outcome, response := describeOIDCResponse(tw, status)
		detail := request + "\n" + response + fmt.Sprintf("\nTook %s\n", time.Since(started).Round(time.Millisecond))
		debugtrace.Record(debugtrace.CategoryOIDC, "", event, outcome, detail)
	}
}

func describeOIDCRequest(r *http.Request) string {
	var out strings.Builder
	fmt.Fprintf(&out, "Request\n  %s %s\n", r.Method, r.URL.Path)
	if session, ok := currentSession(r); ok {
		fmt.Fprintf(&out, "  Signed in as %s\n", session.User.Username)
	}
	if clientID, _, ok := r.BasicAuth(); ok {
		fmt.Fprintf(&out, "  Client authentication: Basic, client_id=%s, secret %s\n", clientID, debugtrace.Redacted)
	}
	if params := debugtrace.Form(r.Form); params != "" {
		fmt.Fprintf(&out, "Parameters\n%s", debugtrace.Indent(params))
	}
	headers := http.Header{}
	for _, name := range []string{"Authorization", "Content-Type", "User-Agent", "Accept", "Origin"} {
		if value := r.Header.Get(name); value != "" {
			headers.Set(name, value)
		}
	}
	if text := debugtrace.Headers(headers); text != "" {
		fmt.Fprintf(&out, "Headers\n%s", debugtrace.Indent(text))
	}
	return out.String()
}

// describeOIDCResponse returns a one-line outcome and the detailed description of the response.
func describeOIDCResponse(tw *traceWriter, status int) (string, string) {
	var out strings.Builder
	outcome := fmt.Sprintf("%d %s", status, http.StatusText(status))
	fmt.Fprintf(&out, "Response\n  %d %s\n", status, http.StatusText(status))
	if location := tw.Header().Get("Location"); location != "" {
		shown := redactLocation(location)
		fmt.Fprintf(&out, "  Location: %s\n", shown)
		outcome = fmt.Sprintf("%d redirect to %s", status, shown)
	}
	body := tw.body
	if len(body) == 0 {
		return outcome, out.String()
	}
	contentType := tw.Header().Get("Content-Type")
	var fields map[string]any
	if json.Unmarshal(body, &fields) == nil {
		if code, ok := fields["error"].(string); ok {
			outcome = fmt.Sprintf("%d %s", status, code)
			if description, ok := fields["error_description"].(string); ok && description != "" {
				outcome += ": " + description
			}
		}
		if idToken, ok := fields["id_token"].(string); ok {
			fmt.Fprintf(&out, "ID token\n%s", debugtrace.Indent(decodeJWT(idToken)))
		}
	}
	if strings.Contains(strings.ToLower(contentType), "html") {
		fmt.Fprintf(&out, "Body\n  (an HTML page, %d bytes)\n", len(body))
	} else {
		fmt.Fprintf(&out, "Body\n%s\n", debugtrace.Indent(debugtrace.Body(contentType, body, 8<<10)))
	}
	return outcome, out.String()
}

// redactLocation shows a redirect target with the authorization code, tokens and any other secret parameter of the
// query and of the fragment replaced.
func redactLocation(location string) string {
	u, err := url.Parse(location)
	if err != nil {
		return "(unparsable)"
	}
	query := u.Query()
	for name := range query {
		if debugtrace.IsSecretName(name) {
			query.Set(name, debugtrace.Redacted)
		}
	}
	u.RawQuery = query.Encode()
	if u.Fragment != "" {
		if fragment, err := url.ParseQuery(u.Fragment); err == nil {
			for name := range fragment {
				if debugtrace.IsSecretName(name) {
					fragment.Set(name, debugtrace.Redacted)
				}
			}
			u.Fragment = ""
			return u.String() + "#" + fragment.Encode()
		}
	}
	return u.String()
}

// decodeJWT shows the header and the claims of a token without its signature. It does not verify anything.
func decodeJWT(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "(not a JWT)\n"
	}
	var out strings.Builder
	for i, label := range []string{"header", "claims"} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			fmt.Fprintf(&out, "%s: (not base64)\n", label)
			continue
		}
		var value any
		if json.Unmarshal(raw, &value) != nil {
			fmt.Fprintf(&out, "%s: %s\n", label, raw)
			continue
		}
		pretty, _ := json.MarshalIndent(value, "", "  ")
		fmt.Fprintf(&out, "%s: %s\n", label, pretty)
	}
	return out.String() + "(the signature is not shown)\n"
}
