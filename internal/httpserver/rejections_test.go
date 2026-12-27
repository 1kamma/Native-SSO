package httpserver

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	out := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return out
}

// A refused request to a protocol endpoint leaves one log line that names the Issuer, and the line carries neither
// the query string nor anything from a page that is not a protocol endpoint.
func TestRejectedProtocolRequestsAreLogged(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	logs := captureLogs(t)
	request := authnRequest("_1", "https://evil.example/metadata", spACS, true)
	resp, body := f.page("/saml/sso?" + url.Values{"SAMLRequest": {request}}.Encode())
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, `"https://evil.example/metadata"`) {
		t.Fatalf("the error does not name the Issuer: %d %q", resp.StatusCode, body)
	}
	line := logs.String()
	for _, want := range []string{"request rejected", "path=/saml/sso", "status=400", "evil.example/metadata"} {
		if !strings.Contains(line, want) {
			t.Errorf("the log lacks %q:\n%s", want, line)
		}
	}
	if strings.Contains(line, request) || strings.Contains(line, "SAMLRequest") {
		t.Errorf("the log carries the query string:\n%s", line)
	}
	// a failed token request is logged too, and a missing page outside the protocol endpoints is not
	_, _ = f.postForm("/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {"x"}}, false)
	if !strings.Contains(logs.String(), "path=/oauth2/token") {
		t.Errorf("a rejected token request was not logged:\n%s", logs.String())
	}
	before := logs.String()
	_, _ = f.page("/no-such-page")
	if logs.String() != before {
		t.Error("a request outside the protocol endpoints was logged")
	}
}

func TestRejectionLogIsLimitedPerClient(t *testing.T) {
	f := newOIDCFixture(t)
	logs := captureLogs(t)
	for i := 0; i < 60; i++ {
		_, _ = f.postForm("/oauth2/token", url.Values{"grant_type": {"authorization_code"}}, false)
	}
	lines := strings.Count(logs.String(), "request rejected")
	if lines == 0 || lines > 25 {
		t.Errorf("%d rejection lines for sixty requests", lines)
	}
	if !strings.Contains(logs.String(), "not logged for a while") {
		t.Error("the first dropped line was not announced")
	}
}

// A request whose Issuer is padded with whitespace (some SPs pretty-print the XML) matches the registered provider.
func TestSAMLIssuerWhitespaceIsTrimmed(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Example SP", spACS, "persistent", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	f.login()
	resp, body := f.page("/saml/sso?" + url.Values{"SAMLRequest": {authnRequest("_9", "\n    "+spEntity+"\n  ", spACS, false)}}.Encode())
	if resp.StatusCode != http.StatusOK {
		t.Errorf("a padded Issuer was refused: %d %s", resp.StatusCode, body)
	}
}

func TestCutRunesNeverSplitsACharacter(t *testing.T) {
	got := cutRunes(strings.Repeat("ש", 400), 300)
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) != 301 { // 300 characters and the mark
		t.Errorf("%d runes, valid %v", utf8.RuneCountInString(got), utf8.ValidString(got))
	}
	if cutRunes("short", 300) != "short" {
		t.Error("a short string was changed")
	}
}

// The wrapper used for the rejection log must not take away what a response writer can do.
func TestTraceWriterKeepsStreamingAndUpgrades(t *testing.T) {
	rec := httptest.NewRecorder()
	tw := &traceWriter{ResponseWriter: rec}
	if err := http.NewResponseController(tw).Flush(); err != nil || !rec.Flushed {
		t.Errorf("flush through the wrapper: %v flushed=%v", err, rec.Flushed)
	}
	if tw.Unwrap() != http.ResponseWriter(rec) {
		t.Error("Unwrap does not return the wrapped writer")
	}
	if _, _, err := tw.Hijack(); err == nil {
		t.Error("a recorder cannot be hijacked, and the wrapper must say so")
	}
}

// A very long path is cut in the log line.
func TestRejectionLogCutsALongPath(t *testing.T) {
	f := newOIDCFixture(t)
	logs := captureLogs(t)
	resp, _ := f.page("/outpost.nativesso/auth/" + strings.Repeat("x", 8000))
	if resp.StatusCode < 400 {
		t.Fatalf("the request was not refused: %d", resp.StatusCode)
	}
	line := logs.String()
	if !strings.Contains(line, "request rejected") || len(line) > 2000 {
		t.Errorf("%d bytes logged:\n%.300s", len(line), line)
	}
}
