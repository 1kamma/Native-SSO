package httpserver

import (
	"net/http"
	"strings"

	"nativesso/internal/config"
	"nativesso/internal/domain"
)

func (h *handler) radiusSettings(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.radiusPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.Saved = r.URL.Query().Get("saved") == "1"
	h.render(w, "radius.html", data)
}

func (h *handler) updateRADIUSSettings(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	settings := domain.RADIUSSettings{ListenAddress: strings.TrimSpace(r.FormValue("listen_address"))}
	if err = config.ValidateRADIUSSettings(settings); err != nil {
		h.renderRADIUSError(w, r, session, err.Error())
		return
	}
	if err = h.backend.UpdateRADIUSSettings(r.Context(), session.User.ID, settings, r.RemoteAddr); err != nil {
		h.renderRADIUSError(w, r, session, err.Error())
		return
	}
	http.Redirect(w, r, "/admin/radius?saved=1", http.StatusSeeOther)
}

func (h *handler) createRADIUSClient(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	client, secret, err := h.backend.CreateRADIUSClient(r.Context(), session.User.ID, strings.TrimSpace(r.FormValue("name")), strings.TrimSpace(r.FormValue("network")), r.FormValue("allow_pap") == "true", r.FormValue("allow_accounting") == "true", r.RemoteAddr)
	data, pageErr := h.radiusPage(r, session)
	if pageErr != nil {
		h.internalError(w, pageErr)
		return
	}
	if err != nil {
		data.Error = err.Error()
	} else {
		data.RADIUSClient, data.RADIUSSecret = &client, secret
	}
	h.render(w, "radius.html", data)
}

func (h *handler) setRADIUSClientStatus(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err = h.backend.SetRADIUSClientActive(r.Context(), session.User.ID, r.FormValue("client_id"), r.FormValue("active") == "true", r.RemoteAddr); err != nil {
		h.renderRADIUSError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Client status updated")
	http.Redirect(w, r, "/admin/radius", http.StatusSeeOther)
}

func (h *handler) radiusPage(r *http.Request, session domain.Session) (page, error) {
	settings, err := h.backend.RADIUSSettings(r.Context(), h.config.DefaultRADIUSSettings())
	if err != nil {
		return page{}, err
	}
	clients, err := h.backend.ListRADIUSClients(r.Context())
	if err != nil {
		return page{}, err
	}
	return page{Title: "RADIUS server", User: &session.User, CSRF: session.CSRFToken, RADIUSSettings: &settings, RADIUSClients: clients}, nil
}

func (h *handler) renderRADIUSError(w http.ResponseWriter, r *http.Request, session domain.Session, problem string) {
	data, err := h.radiusPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.Error = problem
	h.render(w, "radius.html", data)
}
