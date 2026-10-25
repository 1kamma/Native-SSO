package httpserver

import (
	"net/http"
	"strings"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
)

func (h *handler) directorySources(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	data, err := h.sourcesPage(r, session)
	if err != nil { h.internalError(w, err); return }
	h.render(w, "sources.html", data)
}

func (h *handler) createLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	source := ldapSourceFromForm(r)
	if source.Name == "" { h.renderSourcesError(w, r, session, "source name is required"); return }
	if err = ldapsource.Validate(source); err != nil { h.renderSourcesError(w, r, session, err.Error()); return }
	if _, err = h.backend.CreateLDAPSource(r.Context(), session.User.ID, source, r.RemoteAddr); err != nil { h.renderSourcesError(w, r, session, err.Error()); return }
	http.Redirect(w, r, "/admin/sources", http.StatusSeeOther)
}

func (h *handler) editLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed { h.rejectAdmin(w, r, session); return }
	source, err := h.backend.LDAPSource(r.Context(), r.PathValue("id"))
	if err != nil { http.NotFound(w, r); return }
	h.render(w, "source_edit.html", page{Title: "Edit LDAP source", User: &session.User, CSRF: session.CSRFToken, EditLDAPSource: &source})
}

func (h *handler) updateLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	existing, err := h.backend.LDAPSource(r.Context(), r.PathValue("id"))
	if err != nil { http.NotFound(w, r); return }
	source := ldapSourceFromForm(r); source.ID = existing.ID
	if source.BindDN != "" && source.BindPassword == "" { source.BindPassword = existing.BindPassword }
	if source.Name == "" { h.renderEditSourceError(w, session, source, "source name is required"); return }
	if err = ldapsource.Validate(source); err != nil { h.renderEditSourceError(w, session, source, err.Error()); return }
	if err = h.backend.UpdateLDAPSource(r.Context(), session.User.ID, source, r.RemoteAddr); err != nil { h.renderEditSourceError(w, session, source, err.Error()); return }
	http.Redirect(w, r, "/admin/sources", http.StatusSeeOther)
}

func (h *handler) inspectLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	source, err := h.backend.LDAPSource(r.Context(), r.FormValue("source_id"))
	if err != nil { h.renderSourcesError(w, r, session, "LDAP source not found"); return }
	inspection, err := ldapsource.Inspect(source)
	status := "trusted connection and searches succeeded"
	if err != nil { status = err.Error(); _ = h.backend.RecordLDAPSourceInspection(r.Context(), session.User.ID, source.ID, 0, 0, status, r.RemoteAddr); h.renderSourcesError(w, r, session, status); return }
	if err = h.backend.RecordLDAPSourceInspection(r.Context(), session.User.ID, source.ID, inspection.UserCount, inspection.GroupCount, status, r.RemoteAddr); err != nil { h.internalError(w, err); return }
	data, pageErr := h.sourcesPage(r, session); if pageErr != nil { h.internalError(w, pageErr); return }
	source.LastUserCount, source.LastGroupCount, source.LastStatus = inspection.UserCount, inspection.GroupCount, status
	data.InspectedLDAPSource, data.LDAPUserSamples, data.LDAPGroupSamples = &source, inspection.UserSamples, inspection.GroupSamples
	h.render(w, "sources.html", data)
}

func (h *handler) syncLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil { h.internalError(w, err); return }
	if !allowed || !validSessionCSRF(r, session) { http.Error(w, "forbidden", http.StatusForbidden); return }
	source, err := h.backend.LDAPSource(r.Context(), r.FormValue("source_id"))
	if err != nil { h.renderSourcesError(w, r, session, "LDAP source not found"); return }
	snapshot, err := ldapsource.Fetch(source)
	if err != nil { _ = h.backend.RecordLDAPSourceInspection(r.Context(), session.User.ID, source.ID, 0, 0, err.Error(), r.RemoteAddr); h.renderSourcesError(w, r, session, err.Error()); return }
	if err = h.backend.SyncLDAPSource(r.Context(), session.User.ID, source.ID, snapshot, r.RemoteAddr); err != nil { h.renderSourcesError(w, r, session, err.Error()); return }
	status := "trusted connection; directory synchronization succeeded"
	if err = h.backend.RecordLDAPSourceInspection(r.Context(), session.User.ID, source.ID, len(snapshot.Users), len(snapshot.Groups), status, r.RemoteAddr); err != nil { h.internalError(w, err); return }
	http.Redirect(w, r, "/admin/sources", http.StatusSeeOther)
}

func (h *handler) sourcesPage(r *http.Request, session domain.Session) (page, error) {
	sources, err := h.backend.ListLDAPSources(r.Context()); if err != nil { return page{}, err }
	return page{Title: "Directory sources", User: &session.User, CSRF: session.CSRFToken, LDAPSources: sources}, nil
}

func (h *handler) renderSourcesError(w http.ResponseWriter, r *http.Request, session domain.Session, problem string) {
	data, err := h.sourcesPage(r, session); if err != nil { h.internalError(w, err); return }; data.Error = problem; h.render(w, "sources.html", data)
}

func valueOr(value, fallback string) string { value = strings.TrimSpace(value); if value == "" { return fallback }; return value }

func ldapSourceFromForm(r *http.Request) domain.LDAPSource {
	base := strings.TrimSpace(r.FormValue("base_dn"))
	return domain.LDAPSource{
		Name: strings.TrimSpace(r.FormValue("name")), URL: strings.TrimSpace(r.FormValue("url")), StartTLS: r.FormValue("start_tls") == "true", Active: r.FormValue("active") == "true",
		BaseDN: base, UserBaseDN: valueOr(r.FormValue("user_base_dn"), base), GroupBaseDN: valueOr(r.FormValue("group_base_dn"), base),
		UserFilter: valueOr(r.FormValue("user_filter"), "(objectClass=inetOrgPerson)"), GroupFilter: valueOr(r.FormValue("group_filter"), "(objectClass=groupOfNames)"),
		UsernameAttr: valueOr(r.FormValue("username_attr"), "uid"), EmailAttr: valueOr(r.FormValue("email_attr"), "mail"), DisplayNameAttr: valueOr(r.FormValue("display_name_attr"), "cn"),
		GroupNameAttr: valueOr(r.FormValue("group_name_attr"), "cn"), GroupMemberAttr: valueOr(r.FormValue("group_member_attr"), "member"),
		BindDN: strings.TrimSpace(r.FormValue("bind_dn")), BindPassword: r.FormValue("bind_password"), CAPEM: strings.TrimSpace(r.FormValue("ca_pem")),
	}
}

func (h *handler) renderEditSourceError(w http.ResponseWriter, session domain.Session, source domain.LDAPSource, problem string) {
	h.render(w, "source_edit.html", page{Title: "Edit LDAP source", User: &session.User, CSRF: session.CSRFToken, EditLDAPSource: &source, Error: problem})
}
