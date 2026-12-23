package httpserver

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"nativesso/internal/config"
	"nativesso/internal/domain"
)

func (h *handler) ldapSettings(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	settings, err := h.backend.LDAPSettings(r.Context(), h.config.DefaultLDAPSettings())
	if err != nil {
		h.internalError(w, err)
		return
	}
	groups, _ := h.backend.ListGroups(r.Context())
	h.render(w, "ldap.html", page{Title: "LDAP server", User: &session.User, CSRF: session.CSRFToken, LDAPSettings: &settings, Saved: r.URL.Query().Get("saved") == "1", Groups: groups})
}

func (h *handler) updateLDAPSettings(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	limit, parseErr := strconv.Atoi(strings.TrimSpace(r.FormValue("search_limit")))
	tlsMode := strings.ToLower(strings.TrimSpace(r.FormValue("tls_mode")))
	if tlsMode == "" {
		tlsMode = "plain"
	}
	settings := domain.LDAPSettings{
		ListenAddress:  strings.TrimSpace(r.FormValue("listen_address")),
		BaseDN:         strings.ToLower(strings.TrimSpace(r.FormValue("base_dn"))),
		AllowAnonymous: r.FormValue("allow_anonymous") == "true",
		TLSCertFile:    strings.TrimSpace(r.FormValue("tls_cert_file")),
		TLSKeyFile:     strings.TrimSpace(r.FormValue("tls_key_file")),
		TLSMode:        tlsMode,
		SearchLimit:    limit,
		Compat:         r.FormValue("compat"),
		BindGroupID:    r.FormValue("bind_group_id"),
		AnonAttributes: r.FormValue("anon_attributes"),
	}
	if parseErr != nil {
		h.renderLDAPError(w, session, settings, "search limit must be a number")
		return
	}
	if err = config.ValidateLDAPSettings(settings); err != nil {
		h.renderLDAPError(w, session, settings, err.Error())
		return
	}
	if err = h.backend.UpdateLDAPSettings(r.Context(), session.User.ID, settings, r.RemoteAddr); err != nil {
		h.renderLDAPError(w, session, settings, err.Error())
		return
	}
	http.Redirect(w, r, "/admin/ldap?saved=1", http.StatusSeeOther)
}

func (h *handler) renderLDAPError(w http.ResponseWriter, session domain.Session, settings domain.LDAPSettings, problem string) {
	groups, _ := h.backend.ListGroups(context.Background())
	h.render(w, "ldap.html", page{Title: "LDAP server", User: &session.User, CSRF: session.CSRFToken, LDAPSettings: &settings, Error: problem, Groups: groups})
}
