package httpserver

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"

	"nativesso/internal/domain"
	"nativesso/internal/saml"
)

// SAML message recording: while an administrator has it on, every SAML message
// NativeSSO receives or sends is stored with the decoded XML and how
// NativeSSO answered, for debugging integrations. It switches itself off after
// the chosen time, keeps at most a day of messages, and only administrators
// can see them: responses carry signed assertions and users' attributes.

// samlDebugOn reports whether messages are being recorded. The setting is
// read from the database at most every few seconds.
func (h *handler) samlDebugOn(ctx context.Context) bool {
	h.samlDebugMu.Lock()
	defer h.samlDebugMu.Unlock()
	if time.Since(h.samlDebugChecked) > 5*time.Second {
		h.samlDebugUntil = time.Time{}
		if until, err := h.backend.SAMLDebugUntil(ctx); err == nil && until != nil {
			h.samlDebugUntil = *until
		}
		h.samlDebugChecked = time.Now()
	}
	return time.Now().Before(h.samlDebugUntil)
}

func (h *handler) resetSAMLDebugCache() {
	h.samlDebugMu.Lock()
	h.samlDebugChecked = time.Time{}
	h.samlDebugMu.Unlock()
}

// traceWriter remembers the status and the start of an error body.
type traceWriter struct {
	http.ResponseWriter
	status int
	body   []byte
	// all makes the writer keep the start of any body, not only of an error, up to limit bytes (default 2048).
	all   bool
	limit int
}

func (t *traceWriter) WriteHeader(code int) { t.status = code; t.ResponseWriter.WriteHeader(code) }

// Unwrap, Flush and Hijack keep the wrapped writer's abilities (http.ResponseController, streaming responses,
// protocol upgrades) available to whatever runs inside the wrapper.
func (t *traceWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }

func (t *traceWriter) Flush() {
	if f, ok := t.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (t *traceWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := t.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (t *traceWriter) Write(b []byte) (int, error) {
	if t.status == 0 {
		t.status = http.StatusOK
	}
	limit := t.limit
	if limit == 0 {
		limit = 2048
	}
	if (t.status >= 400 || t.all) && len(t.body) < limit {
		t.body = append(t.body, b[:min(len(b), limit-len(t.body))]...)
	}
	return t.ResponseWriter.Write(b)
}

// samlTrace wraps a SAML endpoint: it records the message in the request,
// how NativeSSO answered, and any message sent on by redirect.
func (h *handler) samlTrace(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.samlDebugOn(r.Context()) {
			next(w, r)
			return
		}
		started := time.Now()
		_ = r.ParseForm()
		incoming := samlMessageIn(r, started)
		tw := &traceWriter{ResponseWriter: w}
		next(tw, r)
		ctx := context.WithoutCancel(r.Context())
		if incoming != nil {
			incoming.Outcome = traceOutcome(tw)
			h.recordSAML(ctx, *incoming)
		}
		if location := tw.Header().Get("Location"); location != "" {
			h.recordSAMLRedirect(ctx, location)
		}
	}
}

func (h *handler) recordSAML(ctx context.Context, m domain.SAMLDebugMessage) {
	if err := h.backend.RecordSAMLDebug(ctx, m); err != nil {
		slog.Warn("recording a SAML message failed", "error", err)
	}
}

// recordSAMLOut records a message NativeSSO sends with the HTTP-POST binding.
func (h *handler) recordSAMLOut(ctx context.Context, destination, relay string, xml []byte, outcome string) {
	if !h.samlDebugOn(ctx) {
		return
	}
	m := domain.SAMLDebugMessage{Direction: "out", Binding: "HTTP-POST", Endpoint: destination, RelayState: relay, XML: string(xml), Outcome: outcome, CreatedAt: time.Now()}
	m.MessageType, _ = describeSAML(xml)
	m.Party = hostOf(destination)
	h.recordSAML(ctx, m)
}

// recordSAMLRedirect records a message carried in a redirect (HTTP-Redirect binding).
func (h *handler) recordSAMLRedirect(ctx context.Context, location string) {
	u, err := url.Parse(location)
	if err != nil {
		return
	}
	q := u.Query()
	for _, key := range []string{"SAMLRequest", "SAMLResponse"} {
		value := q.Get(key)
		if value == "" {
			continue
		}
		m := domain.SAMLDebugMessage{Direction: "out", Binding: "HTTP-Redirect", Endpoint: u.Scheme + "://" + u.Host + u.Path, RelayState: q.Get("RelayState"), Party: u.Host, Outcome: "Sent by redirect", CreatedAt: time.Now()}
		if q.Get("Signature") != "" {
			m.Binding += " (signed, " + q.Get("SigAlg") + ")"
		}
		if xml, decodeErr := saml.DecodeMessage(value); decodeErr == nil {
			m.XML = string(xml)
			m.MessageType, _ = describeSAML(xml)
		} else {
			m.Outcome = "Could not decode: " + decodeErr.Error()
		}
		h.recordSAML(ctx, m)
	}
}

// samlMessageIn describes the SAML message in a request, if there is one.
func samlMessageIn(r *http.Request, at time.Time) *domain.SAMLDebugMessage {
	for _, key := range []string{"SAMLRequest", "SAMLResponse"} {
		value := r.Form.Get(key)
		if value == "" {
			continue
		}
		m := &domain.SAMLDebugMessage{Direction: "in", Endpoint: r.URL.Path, RelayState: r.Form.Get("RelayState"), CreatedAt: at, MessageType: key}
		m.Binding = "HTTP-POST"
		if r.Method == http.MethodGet {
			m.Binding = "HTTP-Redirect"
		}
		if r.Form.Get("Signature") != "" {
			m.Binding += " (signed, " + r.Form.Get("SigAlg") + ")"
		}
		xml, err := saml.DecodeMessage(value)
		if err != nil {
			m.XML = value
			m.Party = "(undecodable)"
			return m
		}
		m.XML = string(xml)
		m.MessageType, m.Party = describeSAML(xml)
		return m
	}
	return nil
}

// describeSAML returns a message's type (its root element) and issuer.
func describeSAML(xml []byte) (string, string) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xml); err != nil || doc.Root() == nil {
		return "(not XML)", ""
	}
	root := doc.Root()
	issuer := ""
	if el := root.FindElement("./Issuer"); el != nil {
		issuer = strings.TrimSpace(el.Text())
	}
	return root.Tag, issuer
}

func traceOutcome(t *traceWriter) string {
	status := t.status
	if status == 0 {
		status = http.StatusOK
	}
	switch {
	case status >= 300 && status < 400:
		location := t.Header().Get("Location")
		if u, err := url.Parse(location); err == nil && (u.Query().Has("SAMLRequest") || u.Query().Has("SAMLResponse")) {
			location = u.Scheme + "://" + u.Host + u.Path + " (with a SAML message)"
		}
		return fmt.Sprintf("%d redirect to %s", status, location)
	case status >= 400:
		return fmt.Sprintf("%d: %s", status, strings.TrimSpace(string(t.body)))
	}
	return strconv.Itoa(status) + " OK"
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// prettyXML indents XML for reading; the stored original is kept unchanged.
func prettyXML(raw string) string {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(raw); err != nil {
		return raw
	}
	doc.Indent(2)
	out, err := doc.WriteToString()
	if err != nil {
		return raw
	}
	return out
}

type samlDebugEntry struct {
	domain.SAMLDebugMessage
	Pretty string
}

// samlDebugPage shows the recorded messages and the recording controls.
func (h *handler) samlDebugPage(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, false)
	if !ok {
		return
	}
	messages, err := h.backend.ListSAMLDebug(r.Context(), 500)
	if err != nil {
		h.internalError(w, err)
		return
	}
	until, err := h.backend.SAMLDebugUntil(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	data := page{Title: "SAML message log", User: &session.User, CSRF: session.CSRFToken}
	if until != nil && time.Now().Before(*until) {
		data.SAMLDebugUntil = until
	}
	for _, m := range messages {
		data.SAMLDebug = append(data.SAMLDebug, samlDebugEntry{SAMLDebugMessage: m, Pretty: prettyXML(m.XML)})
	}
	h.render(w, "saml_debug.html", data)
}

// samlDebugControl starts recording for a number of minutes, stops it, or
// clears the recorded messages.
func (h *handler) samlDebugControl(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, true)
	if !ok {
		return
	}
	var err error
	message := ""
	switch r.FormValue("action") {
	case "start":
		minutes, convErr := strconv.Atoi(r.FormValue("minutes"))
		if convErr != nil || minutes < 1 || minutes > 240 {
			http.Error(w, "choose between 1 and 240 minutes", http.StatusBadRequest)
			return
		}
		until := time.Now().Add(time.Duration(minutes) * time.Minute)
		err, message = h.backend.SetSAMLDebug(r.Context(), session.User.ID, &until, r.RemoteAddr), fmt.Sprintf("Recording SAML messages for %d minutes", minutes)
	case "stop":
		err, message = h.backend.SetSAMLDebug(r.Context(), session.User.ID, nil, r.RemoteAddr), "Recording stopped"
	case "clear":
		err, message = h.backend.ClearSAMLDebug(r.Context(), session.User.ID, r.RemoteAddr), "Recorded messages deleted"
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.resetSAMLDebugCache()
	h.flash(w, message)
	http.Redirect(w, r, "/admin/saml/debug", http.StatusSeeOther)
}
