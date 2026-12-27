package httpserver

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"nativesso/internal/debugtrace"
	"nativesso/internal/domain"
)

// debugView is what the shared debug log page shows: the recording controls and the recorded events of one
// category and subject (the OpenID Connect log, or the trace of one source).
type debugView struct {
	Title, Eyebrow, Intro, Warning string
	Category, Subject              string
	Action, BackURL, BackLabel     string
	Hidden                         map[string]string
	Until                          *time.Time
	Events                         []domain.DebugEvent
}

const debugEventLimit = 500

// debugPage shows a debug log. view carries the texts; the events and the recording state are read here.
func (h *handler) debugPage(w http.ResponseWriter, r *http.Request, session domain.Session, view debugView) {
	events, err := h.backend.ListDebug(r.Context(), view.Category, view.Subject, debugEventLimit)
	if err != nil {
		h.internalError(w, err)
		return
	}
	until, err := h.backend.DebugUntil(r.Context(), view.Category, view.Subject)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if until != nil && time.Now().Before(*until) {
		view.Until = until
	}
	view.Events = events
	h.render(w, "debug_log.html", page{Title: view.Title, User: &session.User, CSRF: session.CSRFToken, Debug: &view})
}

// debugControl starts, stops or clears a debug log, then returns to back.
func (h *handler) debugControl(w http.ResponseWriter, r *http.Request, session domain.Session, category, subject, back string) {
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
		err, message = h.backend.SetDebug(r.Context(), session.User.ID, category, subject, &until, r.RemoteAddr), fmt.Sprintf("Recording for %d minutes", minutes)
	case "stop":
		err, message = h.backend.SetDebug(r.Context(), session.User.ID, category, subject, nil, r.RemoteAddr), "Recording stopped"
	case "clear":
		err, message = h.backend.ClearDebug(r.Context(), session.User.ID, category, subject, r.RemoteAddr), "Recorded events deleted"
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.flash(w, message)
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (h *handler) oidcDebugView() debugView {
	return debugView{
		Title: "OpenID Connect message log", Eyebrow: "Access", Category: debugtrace.CategoryOIDC, Action: "/admin/oidc/debug",
		Intro:   "Records the requests NativeSSO receives at its OpenID Connect endpoints (authorize, token, userinfo, revoke) and how it answered each one: the parameters, the response, and the claims of an ID token. Codes, tokens, client secrets and passwords are never shown.",
		Warning: "Messages contain users' claims, so turn it on only while you investigate. Only administrators can see this page; events are kept for at most four hours (the latest 1000).",
		BackURL: "/admin/applications", BackLabel: "Applications",
	}
}

func (h *handler) oidcDebugPage(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, false)
	if !ok {
		return
	}
	h.debugPage(w, r, session, h.oidcDebugView())
}

func (h *handler) oidcDebugControl(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, true)
	if !ok {
		return
	}
	h.debugControl(w, r, session, debugtrace.CategoryOIDC, "", "/admin/oidc/debug")
}
