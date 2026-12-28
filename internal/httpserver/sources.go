package httpserver

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
	"nativesso/internal/radiussource"
	"nativesso/internal/store"
)

func (h *handler) directorySources(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.sourcePermission(r)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.sourcesPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "sources.html", data)
}

func (h *handler) createRADIUSSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	source, parseErr := radiusSourceFromForm(r)
	if parseErr != nil {
		h.renderSourcesError(w, r, session, parseErr.Error())
		return
	}
	if source.Name == "" {
		h.renderSourcesError(w, r, session, "source name is required")
		return
	}
	if err = radiussource.Validate(source); err != nil {
		h.renderSourcesError(w, r, session, err.Error())
		return
	}
	if _, err = h.backend.CreateRADIUSSource(r.Context(), session.User.ID, source, r.RemoteAddr); err != nil {
		h.renderSourcesError(w, r, session, err.Error())
		return
	}
	h.flash(w, "RADIUS source created")
	http.Redirect(w, r, "/admin/sources", http.StatusSeeOther)
}

func (h *handler) editRADIUSSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	source, err := h.backend.RADIUSSource(r.Context(), r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h.render(w, "radius_source_edit.html", page{Title: "Edit RADIUS source", User: &session.User, CSRF: session.CSRFToken, EditRADIUSSource: &source})
}

func (h *handler) updateRADIUSSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	existing, err := h.backend.RADIUSSource(r.Context(), r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	source, parseErr := radiusSourceFromForm(r)
	if parseErr != nil {
		h.renderEditRADIUSSourceError(w, session, existing, parseErr.Error())
		return
	}
	source.ID = existing.ID
	if source.Secret == "" {
		// A saved secret is only reused while the destination is unchanged. Otherwise a delegated administrator could
		// point the source at a server of their own and have it receive the stored secret.
		if !sameDestination(existing.Server, source.Server) {
			h.renderEditRADIUSSourceError(w, session, source, "The server address changed: enter the shared secret again.")
			return
		}
		source.Secret = existing.Secret
	}
	if source.Name == "" {
		h.renderEditRADIUSSourceError(w, session, source, "source name is required")
		return
	}
	if err = radiussource.Validate(source); err != nil {
		h.renderEditRADIUSSourceError(w, session, source, err.Error())
		return
	}
	if err = h.backend.UpdateRADIUSSource(r.Context(), session.User.ID, source, r.RemoteAddr); err != nil {
		h.renderEditRADIUSSourceError(w, session, source, err.Error())
		return
	}
	h.flash(w, "RADIUS source updated")
	http.Redirect(w, r, "/admin/sources", http.StatusSeeOther)
}

func (h *handler) testRADIUSSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !h.connectorTestAllowed(w, session) {
		return
	}
	start := time.Now()
	source, err := h.backend.RADIUSSource(r.Context(), r.FormValue("source_id"))
	if err != nil {
		h.renderSourcesError(w, r, session, "RADIUS source not found")
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	if verr := radiussource.Validate(source); verr != nil {
		h.renderSourcesError(w, r, session, verr.Error())
		return
	}
	err = radiussource.Authenticate(source, username, r.FormValue("password"))
	status := "Access-Accept received for " + username
	if err != nil {
		status = h.connectorFailure(r, start, "radius.test", source.ID, err)
	}
	_ = h.backend.RecordRADIUSSourceTest(r.Context(), session.User.ID, source.ID, status, r.RemoteAddr)
	if err != nil {
		h.renderSourcesError(w, r, session, status)
		return
	}
	data, pageErr := h.sourcesPage(r, session)
	if pageErr != nil {
		h.internalError(w, pageErr)
		return
	}
	data.SourceMessage = status
	h.render(w, "sources.html", data)
}

func (h *handler) linkRADIUSUser(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "radius.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err = h.backend.LinkRADIUSUser(r.Context(), session.User.ID, r.FormValue("source_id"), r.FormValue("user_id"), r.RemoteAddr); err != nil {
		h.renderSourcesError(w, r, session, err.Error())
		return
	}
	h.flash(w, "User linked")
	http.Redirect(w, r, "/admin/sources", http.StatusSeeOther)
}

func (h *handler) createLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	source, parseErr := ldapSourceFromForm(r)
	if parseErr != nil {
		h.renderSourcesError(w, r, session, parseErr.Error())
		return
	}
	if source.Name == "" {
		h.renderSourcesError(w, r, session, "source name is required")
		return
	}
	if err = ldapsource.Validate(source); err != nil {
		h.renderSourcesError(w, r, session, err.Error())
		return
	}
	if _, err = h.backend.CreateLDAPSource(r.Context(), session.User.ID, source, r.RemoteAddr); err != nil {
		h.renderSourcesError(w, r, session, err.Error())
		return
	}
	h.flash(w, "LDAP source created")
	http.Redirect(w, r, "/admin/sources", http.StatusSeeOther)
}

func (h *handler) editLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	source, err := h.backend.LDAPSource(r.Context(), r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h.render(w, "source_edit.html", page{Title: "Edit LDAP source", User: &session.User, CSRF: session.CSRFToken, EditLDAPSource: &source})
}

func (h *handler) updateLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	existing, err := h.backend.LDAPSource(r.Context(), r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	source, parseErr := ldapSourceFromForm(r)
	if parseErr != nil {
		h.renderEditSourceError(w, session, existing, parseErr.Error())
		return
	}
	source.ID = existing.ID
	if source.BindDN != "" && source.BindPassword == "" {
		// The saved bind password is only reused while where it is sent, and who it is sent as, are unchanged.
		if !sameDestination(existing.URL, source.URL) || existing.StartTLS != source.StartTLS || !strings.EqualFold(strings.TrimSpace(existing.BindDN), strings.TrimSpace(source.BindDN)) || existing.CAPEM != source.CAPEM {
			h.renderEditSourceError(w, session, source, "The server address, TLS settings, CA or bind DN changed: enter the bind password again.")
			return
		}
		source.BindPassword = existing.BindPassword
	}
	if source.Name == "" {
		h.renderEditSourceError(w, session, source, "source name is required")
		return
	}
	if err = ldapsource.Validate(source); err != nil {
		h.renderEditSourceError(w, session, source, err.Error())
		return
	}
	if err = h.backend.UpdateLDAPSource(r.Context(), session.User.ID, source, r.RemoteAddr); err != nil {
		h.renderEditSourceError(w, session, source, err.Error())
		return
	}
	h.flash(w, "LDAP source updated")
	http.Redirect(w, r, "/admin/sources", http.StatusSeeOther)
}

func (h *handler) inspectLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !h.connectorTestAllowed(w, session) {
		return
	}
	start := time.Now()
	source, err := h.backend.LDAPSource(r.Context(), r.FormValue("source_id"))
	if err != nil {
		h.renderSourcesError(w, r, session, "LDAP source not found")
		return
	}
	if verr := ldapsource.Validate(source); verr != nil {
		h.renderSourcesError(w, r, session, verr.Error())
		return
	}
	inspection, err := ldapsource.Inspect(source)
	status := "trusted connection and searches succeeded"
	if err != nil {
		status = h.connectorFailure(r, start, "ldap.inspect", source.ID, err)
		_ = h.backend.RecordLDAPSourceInspection(r.Context(), session.User.ID, source.ID, 0, 0, status, r.RemoteAddr)
		h.renderSourcesError(w, r, session, status)
		return
	}
	if err = h.backend.RecordLDAPSourceInspection(r.Context(), session.User.ID, source.ID, inspection.UserCount, inspection.GroupCount, status, r.RemoteAddr); err != nil {
		h.internalError(w, err)
		return
	}
	data, pageErr := h.sourcesPage(r, session)
	if pageErr != nil {
		h.internalError(w, pageErr)
		return
	}
	source.LastUserCount, source.LastGroupCount, source.LastStatus = inspection.UserCount, inspection.GroupCount, status
	data.InspectedLDAPSource, data.LDAPUserSamples, data.LDAPGroupSamples = &source, inspection.UserSamples, inspection.GroupSamples
	h.render(w, "sources.html", data)
}

// detectLDAPSource learns the creation options (object classes, group type,
// POSIX defaults) from the entries already in the directory, saves them and
// opens the source's settings so they can be reviewed and adjusted.
func (h *handler) detectLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !h.connectorTestAllowed(w, session) {
		return
	}
	start := time.Now()
	id := r.FormValue("source_id")
	if source, serr := h.backend.LDAPSource(r.Context(), id); serr != nil {
		h.renderSourcesError(w, r, session, "LDAP source not found")
		return
	} else if verr := ldapsource.Validate(source); verr != nil {
		h.renderSourcesError(w, r, session, verr.Error())
		return
	}
	notes, err := h.backend.DetectLDAPSource(r.Context(), session.User.ID, id, r.RemoteAddr)
	if err != nil {
		h.renderSourcesError(w, r, session, h.connectorFailure(r, start, "ldap.detect", id, err))
		return
	}
	h.flash(w, "Detected from the directory: "+strings.Join(notes, "; ")+". Review the settings below.")
	http.Redirect(w, r, "/admin/sources/ldap/"+id, http.StatusSeeOther)
}

func (h *handler) ldapSyncPermission(r *http.Request) (domain.Session, bool, error) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil || allowed {
		return session, allowed, err
	}
	return h.permission(r, "sources.sync")
}

func (h *handler) syncLDAPSource(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.ldapSyncPermission(r)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !h.connectorTestAllowed(w, session) {
		return
	}
	start := time.Now()
	source, err := h.backend.LDAPSource(r.Context(), r.FormValue("source_id"))
	if err != nil {
		h.renderSourcesError(w, r, session, "LDAP source not found")
		return
	}
	if verr := ldapsource.Validate(source); verr != nil {
		h.renderSourcesError(w, r, session, verr.Error())
		return
	}
	snapshot, err := ldapsource.Fetch(source)
	if err != nil {
		problem := h.connectorFailure(r, start, "ldap.sync", source.ID, err)
		_ = h.backend.RecordLDAPSourceInspection(r.Context(), session.User.ID, source.ID, 0, 0, problem, r.RemoteAddr)
		h.renderSourcesError(w, r, session, problem)
		return
	}
	if err = h.backend.SyncLDAPSource(r.Context(), session.User.ID, source.ID, snapshot, r.RemoteAddr); err != nil {
		h.renderSourcesError(w, r, session, err.Error())
		return
	}
	status := "trusted connection; directory synchronization succeeded"
	if err = h.backend.RecordLDAPSourceInspection(r.Context(), session.User.ID, source.ID, len(snapshot.Users), len(snapshot.Groups), status, r.RemoteAddr); err != nil {
		h.internalError(w, err)
		return
	}
	h.flash(w, "Directory synchronised")
	http.Redirect(w, r, "/admin/sources", http.StatusSeeOther)
}

// apiSyncLDAPSource triggers an LDAP source synchronisation for a service account with
// ldap.manage or sources.sync. POST /api/v1/sources/ldap/{id}/sync
func (h *handler) apiSyncLDAPSource(w http.ResponseWriter, r *http.Request) {
	value := r.Header.Get("Authorization")
	if !strings.HasPrefix(value, "Bearer ") {
		oauthError(w, http.StatusUnauthorized, "invalid_token", "service bearer token is required")
		return
	}
	account, permissions, err := h.serviceCredential(r, strings.TrimSpace(strings.TrimPrefix(value, "Bearer ")))
	if err != nil {
		oauthError(w, http.StatusUnauthorized, "invalid_token", "service token is invalid")
		return
	}
	if !serviceHasPermission(permissions, "ldap.manage") && !serviceHasPermission(permissions, "sources.sync") {
		oauthError(w, http.StatusForbidden, "insufficient_scope", "ldap.manage or sources.sync is required")
		return
	}
	if !h.limiter.Allow("connector-sync-api|"+account.ID, connectorSyncBurst, connectorSyncRate) {
		w.Header().Set("Retry-After", "30")
		oauthError(w, http.StatusTooManyRequests, "rate_limited", "too many synchronizations; wait a moment")
		return
	}
	start := time.Now()
	// Audit rows reference users, so a service account is named in the request details instead of as the actor
	// (an account id as actor_id fails the foreign key and loses the row). The sync runs under the account's own
	// rights, not as a trusted job.
	ctx := store.WithRequestMeta(r.Context(), map[string]string{"service_account": account.ID, "service_account_name": account.Name})
	ctx = store.WithActor(ctx, store.Actor{ServiceAccount: true, ServiceAccountPermissions: permissions})
	source, err := h.backend.LDAPSource(ctx, r.PathValue("id"))
	if err != nil {
		writeObject(w, http.StatusNotFound, map[string]any{"error": "LDAP source not found"})
		return
	}
	if verr := ldapsource.Validate(source); verr != nil {
		writeObject(w, http.StatusUnprocessableEntity, map[string]any{"error": verr.Error()})
		return
	}
	snapshot, err := ldapsource.Fetch(source)
	if err != nil {
		problem := h.connectorFailure(r, start, "ldap.sync", source.ID, err)
		_ = h.backend.RecordLDAPSourceInspection(ctx, "", source.ID, 0, 0, problem, r.RemoteAddr)
		writeObject(w, http.StatusBadGateway, map[string]any{"error": problem})
		return
	}
	if err = h.backend.SyncLDAPSource(ctx, "", source.ID, snapshot, r.RemoteAddr); err != nil {
		writeObject(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	status := "trusted connection; directory synchronization succeeded"
	_ = h.backend.RecordLDAPSourceInspection(ctx, "", source.ID, len(snapshot.Users), len(snapshot.Groups), status, r.RemoteAddr)
	writeObject(w, http.StatusOK, map[string]any{"source_id": source.ID, "users": len(snapshot.Users), "groups": len(snapshot.Groups), "status": status})
}

// sameDestination compares two connector addresses (a URL or host:port) ignoring case and a trailing slash.
func sameDestination(a, b string) bool {
	norm := func(v string) string { return strings.TrimRight(strings.ToLower(strings.TrimSpace(v)), "/") }
	return norm(a) == norm(b)
}

func serviceHasPermission(permissions []string, name string) bool {
	for _, p := range permissions {
		if p == name {
			return true
		}
	}
	return false
}

func (h *handler) sourcesPage(r *http.Request, session domain.Session) (page, error) {
	sources, err := h.backend.ListLDAPSources(r.Context())
	if err != nil {
		return page{}, err
	}
	radiusSources, err := h.backend.ListRADIUSSources(r.Context())
	if err != nil {
		return page{}, err
	}
	canLDAP, err := h.backend.HasPermission(r.Context(), session.User.ID, "ldap.manage")
	if err != nil {
		return page{}, err
	}
	canRADIUS, err := h.backend.HasPermission(r.Context(), session.User.ID, "radius.manage")
	if err != nil {
		return page{}, err
	}
	users, err := h.backend.ListUsers(r.Context())
	if err != nil {
		return page{}, err
	}
	fresh := &domain.LDAPSource{Provision: domain.LDAPProvisioning{UserClasses: "inetOrgPerson", UserRDNAttr: "uid", GroupKind: domain.LDAPGroupOfNames, HomeTemplate: "/home/{username}", LoginShell: "/bin/bash"}}
	return page{Title: "Directory sources", NewLDAPSource: fresh, User: &session.User, CSRF: session.CSRFToken, Users: users, LDAPSources: sources, RADIUSSources: radiusSources, CanManageLDAP: canLDAP, CanManageRADIUS: canRADIUS}, nil
}

func (h *handler) renderSourcesError(w http.ResponseWriter, r *http.Request, session domain.Session, problem string) {
	data, err := h.sourcesPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.Error = problem
	h.render(w, "sources.html", data)
}

func valueOr(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func ldapSourceFromForm(r *http.Request) (domain.LDAPSource, error) {
	base := strings.TrimSpace(r.FormValue("base_dn"))
	interval := 0
	if value := strings.TrimSpace(r.FormValue("sync_interval_minutes")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return domain.LDAPSource{}, fmt.Errorf("sync interval must be a number of minutes")
		}
		interval = parsed
	}
	defaultGID, err := optionalInt(r.FormValue("default_gid"), "default GID")
	if err != nil {
		return domain.LDAPSource{}, err
	}
	firstID, err := optionalInt(r.FormValue("first_id"), "first ID")
	if err != nil {
		return domain.LDAPSource{}, err
	}
	provisioning := domain.LDAPProvisioning{
		CreateUsers: r.FormValue("create_users") == "true", CreateGroups: r.FormValue("create_groups") == "true",
		UserClasses: strings.TrimSpace(r.FormValue("user_classes")), UserRDNAttr: strings.TrimSpace(r.FormValue("user_rdn_attr")), UserExtraAttrs: strings.TrimSpace(r.FormValue("user_extra_attrs")),
		GroupKind: strings.TrimSpace(r.FormValue("group_kind")), GroupExtraClasses: strings.TrimSpace(r.FormValue("group_extra_classes")), GroupExtraAttrs: strings.TrimSpace(r.FormValue("group_extra_attrs")),
		HomeTemplate: strings.TrimSpace(r.FormValue("home_template")), LoginShell: strings.TrimSpace(r.FormValue("login_shell")), DefaultGID: defaultGID, FirstID: firstID,
	}
	imports, err := ldapsource.ParseAttributeList(r.FormValue("import_attributes"))
	if err != nil {
		return domain.LDAPSource{}, err
	}
	protectedDNs, err := ldapsource.ParseDNList(r.FormValue("protected_dns"))
	if err != nil {
		return domain.LDAPSource{}, fmt.Errorf("protected DNs: %w", err)
	}
	protectedGroups, err := ldapsource.ParseDNList(r.FormValue("protected_groups"))
	if err != nil {
		return domain.LDAPSource{}, fmt.Errorf("protected groups: %w", err)
	}
	source := domain.LDAPSource{ImportAttributes: imports, ProtectedDNs: protectedDNs, ProtectedGroups: protectedGroups,
		Name: strings.TrimSpace(r.FormValue("name")), URL: strings.TrimSpace(r.FormValue("url")), StartTLS: r.FormValue("start_tls") == "true", Active: r.FormValue("active") == "true",
		BaseDN: base, UserBaseDN: valueOr(r.FormValue("user_base_dn"), base), GroupBaseDN: valueOr(r.FormValue("group_base_dn"), base),
		UserFilter: valueOr(r.FormValue("user_filter"), "(objectClass=inetOrgPerson)"), GroupFilter: valueOr(r.FormValue("group_filter"), "(objectClass=groupOfNames)"),
		UsernameAttr: valueOr(r.FormValue("username_attr"), "uid"), EmailAttr: valueOr(r.FormValue("email_attr"), "mail"), DisplayNameAttr: valueOr(r.FormValue("display_name_attr"), "cn"),
		GroupNameAttr: valueOr(r.FormValue("group_name_attr"), "cn"), GroupMemberAttr: valueOr(r.FormValue("group_member_attr"), "member"),
		BindDN: strings.TrimSpace(r.FormValue("bind_dn")), BindPassword: r.FormValue("bind_password"), CAPEM: strings.TrimSpace(r.FormValue("ca_pem")), SyncIntervalMinutes: interval,
		WriteProfile: r.FormValue("write_profile") == "true", PasswordWrite: strings.TrimSpace(r.FormValue("password_write")),
		WriteGroups:  r.FormValue("write_groups") == "true",
		Provision:    provisioning,
		IdentityMode: strings.TrimSpace(r.FormValue("identity_mode")), IdentityAttr: strings.TrimSpace(r.FormValue("identity_attr")),
	}
	if preset := strings.TrimSpace(r.FormValue("preset")); preset != "" {
		if err := ldapsource.ApplyPreset(&source, preset); err != nil {
			return domain.LDAPSource{}, err
		}
	}
	return source, nil
}

func (h *handler) renderEditSourceError(w http.ResponseWriter, session domain.Session, source domain.LDAPSource, problem string) {
	h.render(w, "source_edit.html", page{Title: "Edit LDAP source", User: &session.User, CSRF: session.CSRFToken, EditLDAPSource: &source, Error: problem})
}

func (h *handler) sourcePermission(r *http.Request) (domain.Session, bool, error) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil || allowed {
		return session, allowed, err
	}
	return h.permission(r, "radius.manage")
}

func radiusSourceFromForm(r *http.Request) (domain.RADIUSSource, error) {
	timeout, err := strconv.Atoi(strings.TrimSpace(r.FormValue("timeout_seconds")))
	if err != nil {
		return domain.RADIUSSource{}, fmt.Errorf("timeout must be a number")
	}
	return domain.RADIUSSource{Name: strings.TrimSpace(r.FormValue("name")), Server: strings.TrimSpace(r.FormValue("server")), Secret: r.FormValue("secret"), TimeoutSecs: timeout, JITProvision: r.FormValue("jit_provision") == "true", Active: r.FormValue("active") == "true"}, nil
}

func (h *handler) renderEditRADIUSSourceError(w http.ResponseWriter, session domain.Session, source domain.RADIUSSource, problem string) {
	h.render(w, "radius_source_edit.html", page{Title: "Edit RADIUS source", User: &session.User, CSRF: session.CSRFToken, EditRADIUSSource: &source, Error: problem})
}
