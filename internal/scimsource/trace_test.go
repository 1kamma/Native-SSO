package scimsource

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"nativesso/internal/debugtrace"
	"nativesso/internal/domain"
)

type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) DebugActive(category, subject string) bool {
	return category == "source" && subject == "src-1"
}
func (r *recorder) DebugRecord(category, subject, event, outcome, detail string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event+"|"+outcome+"|"+detail)
}

// While debugging is on for the source, its requests and the provider's answers are traced, and the bearer token
// is not.
func TestFetchTracesTheHTTPExchangeWithoutTheToken(t *testing.T) {
	t.Setenv("NATIVESSO_ALLOW_PRIVATE_EGRESS", "true") // the test provider is on loopback
	sink := &recorder{}
	debugtrace.Install(sink)
	t.Cleanup(func() { debugtrace.Install(nil) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/scim+json")
		if strings.HasSuffix(r.URL.Path, "/Groups") {
			_, _ = w.Write([]byte(`{"totalResults":0,"Resources":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":1,"Resources":[{"id":"u1","userName":"ann","active":true,"emails":[{"value":"ann@example.com","primary":true}]}]}`))
	}))
	defer server.Close()
	source := domain.SCIMSource{ID: "src-1", BaseURL: server.URL, Token: "BEARER-TOKEN-VALUE"}
	if _, err := Fetch(context.Background(), source); err != nil {
		t.Fatal(err)
	}
	trace := strings.Join(sink.events, "\n---\n")
	for _, want := range []string{"HTTP GET", "/Users", "200 OK", "Authorization: Bearer [redacted]", `"userName": "ann"`, "startIndex"} {
		if !strings.Contains(trace, want) {
			t.Errorf("the trace lacks %q:\n%s", want, trace)
		}
	}
	if strings.Contains(trace, "BEARER-TOKEN-VALUE") {
		t.Error("the bearer token is in the trace")
	}
}
