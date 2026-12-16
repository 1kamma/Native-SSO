package httpserver

import (
	"net/http"
	"strconv"

	"nativesso/internal/domain"
)

// adminAction runs a mutating admin request that needs one permission and a valid CSRF token.
func (h *handler) adminAction(w http.ResponseWriter, r *http.Request, permission, template, redirect, msg string, render func(session domain.Session) (page, error), run func(session domain.Session) error) {
	session, allowed, err := h.permission(r, permission)
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	if err = run(session); err != nil {
		data, _ := render(session)
		data.Error = err.Error()
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, template, data)
		return
	}
	if msg != "" { h.flash(w, msg) }
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func (h *handler) tasksData(r *http.Request, session domain.Session) (page, error) {
	tasks, err := h.backend.ListScheduledTasks(r.Context())
	return page{Title: "Scheduled tasks", User: &session.User, CSRF: session.CSRFToken, Tasks: tasks}, err
}

func (h *handler) tasksPage(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "tasks.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	data, err := h.tasksData(r, session)
	if err != nil { h.internalError(w, err); return }
	h.render(w, "tasks.html", data)
}

func (h *handler) tasksUpdate(w http.ResponseWriter, r *http.Request) {
	h.adminAction(w, r, "tasks.manage", "tasks.html", "/admin/tasks", "Task saved", func(s domain.Session) (page, error) { return h.tasksData(r, s) }, func(s domain.Session) error {
		interval, err := strconv.Atoi(r.FormValue("interval_minutes"))
		if err != nil { interval = 0 }
		param, err := strconv.Atoi(r.FormValue("param"))
		if err != nil { param = 0 }
		return h.backend.UpdateScheduledTask(r.Context(), s.User.ID, r.FormValue("name"), r.FormValue("enabled") == "on", interval, param, r.RemoteAddr)
	})
}

func (h *handler) tasksRun(w http.ResponseWriter, r *http.Request) {
	h.adminAction(w, r, "tasks.manage", "tasks.html", "/admin/tasks", "Task started", func(s domain.Session) (page, error) { return h.tasksData(r, s) }, func(s domain.Session) error {
		return h.backend.RunScheduledTaskNow(r.Context(), s.User.ID, r.FormValue("name"), r.RemoteAddr)
	})
}

func (h *handler) notificationsData(r *http.Request, session domain.Session) (page, error) {
	rules, err := h.backend.ListNotificationRules(r.Context())
	return page{Title: "Event notifications", User: &session.User, CSRF: session.CSRFToken, Rules: rules}, err
}

func (h *handler) notificationsPage(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "notifications.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	data, err := h.notificationsData(r, session)
	if err != nil { h.internalError(w, err); return }
	h.render(w, "notifications.html", data)
}

func (h *handler) notificationsCreate(w http.ResponseWriter, r *http.Request) {
	h.adminAction(w, r, "notifications.manage", "notifications.html", "/admin/notifications", "Notification rule created", func(s domain.Session) (page, error) { return h.notificationsData(r, s) }, func(s domain.Session) error {
		return h.backend.CreateNotificationRule(r.Context(), s.User.ID, r.FormValue("name"), r.FormValue("event_pattern"), r.FormValue("channel"), r.FormValue("target"), r.FormValue("secret"), r.RemoteAddr)
	})
}

func (h *handler) notificationsStatus(w http.ResponseWriter, r *http.Request) {
	h.adminAction(w, r, "notifications.manage", "notifications.html", "/admin/notifications", "Notification rule updated", func(s domain.Session) (page, error) { return h.notificationsData(r, s) }, func(s domain.Session) error {
		return h.backend.SetNotificationRuleActive(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("active") == "true", r.RemoteAddr)
	})
}

func (h *handler) notificationsDelete(w http.ResponseWriter, r *http.Request) {
	h.adminAction(w, r, "notifications.manage", "notifications.html", "/admin/notifications", "Notification rule deleted", func(s domain.Session) (page, error) { return h.notificationsData(r, s) }, func(s domain.Session) error {
		return h.backend.DeleteNotificationRule(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
	})
}
