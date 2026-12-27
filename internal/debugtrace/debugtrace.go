// Package debugtrace lets the code that talks to a source (a directory, a RADIUS server, a SCIM or OpenID Connect
// provider) leave a detailed trace when an administrator has switched debugging on for that source. When it is off
// the cost of a call is one cached lookup.
//
// Nothing in a trace is a secret: passwords, shared secrets, tokens and authorization headers are replaced with
// "[redacted]" by the helpers here before an event is recorded, and a trace is kept for at most four hours.
package debugtrace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Categories.
const (
	CategoryOIDC   = "oidc"
	CategorySource = "source"
)

// Sink stores events and says whether a category and subject are being recorded. The store implements it.
type Sink interface {
	DebugActive(category, subject string) bool
	DebugRecord(category, subject, event, outcome, detail string)
}

var (
	mu   sync.RWMutex
	sink Sink
)

// Install sets where events go. A process that never calls it records nothing.
func Install(s Sink) {
	mu.Lock()
	sink = s
	mu.Unlock()
}

// Active reports whether events for the subject are being recorded.
func Active(category, subject string) bool {
	mu.RLock()
	s := sink
	mu.RUnlock()
	return s != nil && s.DebugActive(category, subject)
}

// Record stores one event when recording is on for the subject.
func Record(category, subject, event, outcome, detail string) {
	mu.RLock()
	s := sink
	mu.RUnlock()
	if s == nil || !s.DebugActive(category, subject) {
		return
	}
	s.DebugRecord(category, subject, event, outcome, detail)
}

// Source records an event of a source's trace.
func Source(sourceID, event, outcome, detail string) {
	Record(CategorySource, sourceID, event, outcome, detail)
}

// Redacted replaces a secret in a trace.
const Redacted = "[redacted]"

// secretNames are parameter, header, attribute and JSON field names whose values never appear in a trace.
var secretNames = map[string]bool{
	"password": true, "passwd": true, "pass": true, "secret": true, "client_secret": true, "shared_secret": true,
	"code": true, "code_verifier": true, "access_token": true, "refresh_token": true, "id_token": true, "token": true,
	"assertion": true, "authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true,
	"bind_password": true, "userpassword": true, "unicodepwd": true, "unixuserpassword": true, "ntpassword": true,
	"sambantpassword": true, "samblmpassword": true, "authpassword": true, "x-api-key": true, "api_key": true,
	"apikey": true, "bearer": true, "private_key": true,
}

// IsSecretName reports whether a value stored under this name must not be shown.
func IsSecretName(name string) bool { return secretNames[strings.ToLower(strings.TrimSpace(name))] }

// Form formats form values one per line, secrets replaced, in a stable order.
func Form(values url.Values) string {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	var out strings.Builder
	for _, name := range names {
		for _, value := range values[name] {
			if IsSecretName(name) {
				value = Redacted
			}
			fmt.Fprintf(&out, "%s: %s\n", name, value)
		}
	}
	return out.String()
}

// Headers formats request or response headers, secrets replaced.
func Headers(header http.Header) string {
	names := make([]string, 0, len(header))
	for name := range header {
		names = append(names, name)
	}
	sort.Strings(names)
	var out strings.Builder
	for _, name := range names {
		for _, value := range header[name] {
			if IsSecretName(name) {
				if strings.EqualFold(name, "authorization") {
					scheme, _, _ := strings.Cut(value, " ")
					value = scheme + " " + Redacted
				} else {
					value = Redacted
				}
			}
			fmt.Fprintf(&out, "%s: %s\n", name, value)
		}
	}
	return out.String()
}

// Body shortens a body and replaces secret fields of a JSON or form-encoded body. Text that is neither is shown as
// it is, cut at max bytes.
func Body(contentType string, body []byte, max int) string {
	text := body
	kind := strings.ToLower(contentType)
	switch {
	case strings.Contains(kind, "json") || (len(bytes.TrimSpace(body)) > 0 && bytes.TrimSpace(body)[0] == '{'):
		var value any
		if err := json.Unmarshal(body, &value); err == nil {
			value = redactJSON(value)
			if pretty, err := json.MarshalIndent(value, "", "  "); err == nil {
				text = pretty
			}
		}
	case strings.Contains(kind, "x-www-form-urlencoded"):
		if values, err := url.ParseQuery(string(body)); err == nil {
			text = []byte(Form(values))
		}
	}
	if max > 0 && len(text) > max {
		return string(text[:max]) + fmt.Sprintf("\n… (%d more bytes not shown)", len(text)-max)
	}
	return string(text)
}

func redactJSON(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			if IsSecretName(key) {
				v[key] = Redacted
			} else {
				v[key] = redactJSON(item)
			}
		}
	case []any:
		for i, item := range v {
			v[i] = redactJSON(item)
		}
	}
	return value
}

// Transport wraps an HTTP client's transport so that, while debugging is on for the source, every request and
// response is recorded: method, URL (the query string is shown with secrets replaced), headers, the start of the
// body, status, duration and errors.
func Transport(sourceID string, next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	return &tracingTransport{sourceID: sourceID, next: next}
}

type tracingTransport struct {
	sourceID string
	next     http.RoundTripper
}

const traceBodyLimit = 8 << 10

func (t *tracingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !Active(CategorySource, t.sourceID) {
		return t.next.RoundTrip(req)
	}
	started := time.Now()
	var sent []byte
	if req.Body != nil && req.GetBody != nil {
		if copy, err := req.GetBody(); err == nil {
			sent, _ = io.ReadAll(io.LimitReader(copy, traceBodyLimit+1))
			copy.Close()
		}
	}
	var detail strings.Builder
	fmt.Fprintf(&detail, "Request\n  %s %s\n%s", req.Method, redactedURL(req.URL), indent(Headers(req.Header)))
	if len(sent) > 0 {
		fmt.Fprintf(&detail, "Request body\n%s\n", indent(Body(req.Header.Get("Content-Type"), sent, traceBodyLimit)))
	}
	resp, err := t.next.RoundTrip(req)
	elapsed := time.Since(started).Round(time.Millisecond)
	if err != nil {
		fmt.Fprintf(&detail, "Error after %s\n  %v\n", elapsed, err)
		Source(t.sourceID, "HTTP "+req.Method+" "+req.URL.Host, "error: "+err.Error(), detail.String())
		return nil, err
	}
	received, _ := io.ReadAll(io.LimitReader(resp.Body, traceBodyLimit+1))
	rest, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(received), bytes.NewReader(rest)))
	fmt.Fprintf(&detail, "Response after %s\n  %s\n%s", elapsed, resp.Status, indent(Headers(resp.Header)))
	if len(received) > 0 {
		fmt.Fprintf(&detail, "Response body\n%s\n", indent(Body(resp.Header.Get("Content-Type"), received, traceBodyLimit)))
	}
	Source(t.sourceID, "HTTP "+req.Method+" "+req.URL.Host+req.URL.Path, resp.Status, detail.String())
	return resp, nil
}

// redactedURL shows a URL with secret query parameters replaced.
func redactedURL(u *url.URL) string {
	copy := *u
	query := copy.Query()
	for name := range query {
		if IsSecretName(name) {
			query.Set(name, Redacted)
		}
	}
	copy.RawQuery = query.Encode()
	copy.User = nil
	return copy.String()
}

func indent(text string) string {
	if text == "" {
		return ""
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for i, line := range lines {
		lines[i] = "  " + line
	}
	return strings.Join(lines, "\n") + "\n"
}

// Indent is indent for callers that build multi-line details.
func Indent(text string) string { return indent(text) }

type sourceKey struct{}

// WithSource marks the requests made with ctx as belonging to a source, so that a shared HTTP client (see
// ContextTransport) can trace them for that source.
func WithSource(ctx context.Context, sourceID string) context.Context {
	return context.WithValue(ctx, sourceKey{}, sourceID)
}

// SourceFrom returns the source a context was marked with, or "".
func SourceFrom(ctx context.Context) string {
	id, _ := ctx.Value(sourceKey{}).(string)
	return id
}

// ContextTransport traces the requests whose context names a source (WithSource) while debugging is on for it. For
// an HTTP client shared by all sources of a kind.
func ContextTransport(next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	return contextTransport{next: next}
}

type contextTransport struct{ next http.RoundTripper }

func (c contextTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	id := SourceFrom(req.Context())
	if id == "" || !Active(CategorySource, id) {
		return c.next.RoundTrip(req)
	}
	return (&tracingTransport{sourceID: id, next: c.next}).RoundTrip(req)
}
