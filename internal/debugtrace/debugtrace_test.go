package debugtrace

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

type memorySink struct {
	mu     sync.Mutex
	active map[string]bool
	events []string
}

func (m *memorySink) DebugActive(category, subject string) bool {
	return m.active[category+"/"+subject]
}
func (m *memorySink) DebugRecord(category, subject, event, outcome, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, category+"/"+subject+"|"+event+"|"+outcome+"|"+detail)
}

func TestNothingIsRecordedWhileOff(t *testing.T) {
	sink := &memorySink{active: map[string]bool{}}
	Install(sink)
	t.Cleanup(func() { Install(nil) })
	Source("s1", "connect", "ok", "x")
	if len(sink.events) != 0 || Active(CategorySource, "s1") {
		t.Errorf("recorded while off: %v", sink.events)
	}
	sink.active["source/s1"] = true
	Source("s1", "connect", "ok", "x")
	Source("s2", "connect", "ok", "x") // another source is not being debugged
	if len(sink.events) != 1 {
		t.Errorf("events: %v", sink.events)
	}
}

func TestSecretsNeverAppear(t *testing.T) {
	form := Form(url.Values{"grant_type": {"authorization_code"}, "code": {"SECRET-CODE"}, "client_secret": {"SECRET-CS"}, "Password": {"SECRET-PW"}, "state": {"visible-state"}})
	if strings.Contains(form, "SECRET") || !strings.Contains(form, "grant_type: authorization_code") || !strings.Contains(form, "state: visible-state") {
		t.Errorf("form:\n%s", form)
	}
	headers := Headers(http.Header{"Authorization": {"Bearer SECRET-TOKEN"}, "Cookie": {"sid=SECRET"}, "Content-Type": {"application/json"}})
	if strings.Contains(headers, "SECRET") || !strings.Contains(headers, "Authorization: Bearer [redacted]") || !strings.Contains(headers, "Content-Type: application/json") {
		t.Errorf("headers:\n%s", headers)
	}
	body := Body("application/json", []byte(`{"user":"ann","access_token":"SECRET-AT","nested":{"refresh_token":"SECRET-RT","list":[{"password":"SECRET-PW"}]}}`), 1000)
	if strings.Contains(body, "SECRET") || !strings.Contains(body, `"user": "ann"`) {
		t.Errorf("json:\n%s", body)
	}
	long := Body("text/plain", []byte(strings.Repeat("a", 100)), 10)
	if !strings.HasPrefix(long, "aaaaaaaaaa") || !strings.Contains(long, "90 more bytes") {
		t.Errorf("cut: %q", long)
	}
	if encoded := Body("application/x-www-form-urlencoded", []byte("code=SECRET&x=1"), 100); strings.Contains(encoded, "SECRET") {
		t.Errorf("form body: %s", encoded)
	}
}

// While debugging is on, the HTTP client of a source records the whole exchange, without the secrets and without
// changing what the caller receives.
func TestTransportRecordsTheExchange(t *testing.T) {
	sink := &memorySink{active: map[string]bool{"source/src": true}}
	Install(sink)
	t.Cleanup(func() { Install(nil) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sid=SECRET")
		_, _ = w.Write([]byte(`{"ok":true,"access_token":"SECRET-AT"}`))
	}))
	defer server.Close()
	client := &http.Client{Transport: Transport("src", nil)}
	req, _ := http.NewRequest("POST", server.URL+"/Users?filter=a&token=SECRET-Q", strings.NewReader(`{"userName":"ann","password":"SECRET-PW"}`))
	req.Header.Set("Authorization", "Bearer SECRET-AUTH")
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "SECRET-AT") {
		t.Errorf("the caller's response was changed: %s", body)
	}
	if len(sink.events) != 1 {
		t.Fatalf("events: %v", sink.events)
	}
	event := sink.events[0]
	for _, want := range []string{"POST", "/Users", "200 OK", `"userName": "ann"`, "Authorization: Bearer [redacted]", `"ok": true`, "Response after"} {
		if !strings.Contains(event, want) {
			t.Errorf("the trace lacks %q:\n%s", want, event)
		}
	}
	if strings.Contains(event, "SECRET") {
		t.Errorf("a secret reached the trace:\n%s", event)
	}
	// off: nothing is recorded
	sink.active["source/src"] = false
	sink.events = nil
	resp2, err := client.Get(server.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if len(sink.events) != 0 {
		t.Errorf("recorded while off: %v", sink.events)
	}
}

func TestTransportRecordsFailures(t *testing.T) {
	sink := &memorySink{active: map[string]bool{"source/src": true}}
	Install(sink)
	t.Cleanup(func() { Install(nil) })
	client := &http.Client{Transport: Transport("src", nil)}
	if _, err := client.Get("http://127.0.0.1:1/never"); err == nil {
		t.Fatal("expected a connection error")
	}
	if len(sink.events) != 1 || !strings.Contains(sink.events[0], "error") || !strings.Contains(sink.events[0], "refused") {
		t.Errorf("events: %v", sink.events)
	}
}
