package httpserver

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/mailer"
)

// registerAccess adds application access, the user detail page and email settings.
func (h *handler) registerAccess() {
	h.mux.HandleFunc("GET /admin/access", h.accessPage)
	h.mux.HandleFunc("POST /admin/access/settings", h.accessSettings)
	h.mux.HandleFunc("POST /admin/access/methods", h.accessMethods)
	h.mux.HandleFunc("POST /admin/access/assign", h.accessAssign)
	h.mux.HandleFunc("POST /admin/access/unassign", h.accessUnassign)
	h.mux.HandleFunc("POST /admin/access/delete", h.accessDelete)
	h.mux.HandleFunc("GET /admin/users/{id}", h.userDetail)
	h.mux.HandleFunc("GET /admin/email", h.emailPage)
	h.mux.HandleFunc("POST /admin/email", h.emailSave)
	h.mux.HandleFunc("POST /admin/email/test", h.emailTest)
}

// accessView is what one administrator may see and change on the access page.
type accessView struct {
	session     domain.Session
	oidcRead    domain.Scope
	oidcWrite   domain.Scope
	samlWrite   bool
	proxyManage bool
}

func (h *handler) accessViewFor(r *http.Request) (accessView, bool, error) {
	session, ok := currentSession(r)
	if !ok {
		return accessView{}, false, nil
	}
	view := accessView{session: session}
	var err error
	if view.oidcRead, err = h.backend.ScopeFor(r.Context(), session.User.ID, "applications.read", "application"); err != nil {
		return view, false, err
	}
	if view.oidcWrite, err = h.backend.ScopeFor(r.Context(), session.User.ID, "applications.write", "application"); err != nil {
		return view, false, err
	}
	if view.samlWrite, err = h.backend.HasPermission(r.Context(), session.User.ID, "applications.write"); err != nil {
		return view, false, err
	}
	if view.proxyManage, err = h.backend.HasPermission(r.Context(), session.User.ID, "proxy.manage"); err != nil {
		return view, false, err
	}
	return view, view.oidcRead.Any() || view.proxyManage, nil
}

// canSee: OIDC follows the per-application read scope, SAML needs global
// application read access, proxy applications need proxy.manage.
func (v accessView) canSee(kind, id string) bool {
	switch kind {
	case domain.AppOIDC:
		return v.oidcRead.Allows(id)
	case domain.AppSAML:
		return v.oidcRead.All
	case domain.AppProxy:
		return v.proxyManage
	}
	return false
}

// canChange mirrors the permissions that already govern each kind of application.
func (v accessView) canChange(kind, id string) bool {
	switch kind {
	case domain.AppOIDC:
		return v.oidcWrite.Allows(id)
	case domain.AppSAML:
		return v.samlWrite
	case domain.AppProxy:
		return v.proxyManage
	}
	return false
}

type accessRow struct {
	domain.AppAccess
	CanChange bool
}

// accessPanel is one application's access section, shown on the page of the
// application itself. FreeGroups and FreeUsers hold only those not assigned
// yet, so a subject that already has access never appears in the picker.
type accessPanel struct {
	Row        accessRow
	CSRF       string
	Return     string
	FreeGroups []domain.Group
	FreeUsers  []domain.User
	// Methods offers every sign-in method; MethodNames lists those accepted.
	Methods     []methodOption
	MethodNames []string
}

// accessReturns are the pages that embed access sections; a form may ask to be
// sent back to one of them (and only these) after a change.
var accessReturns = map[string]bool{"/admin/applications": true, "/admin/saml": true, "/admin/proxy": true, "/admin/access": true}

func safeAccessReturn(value string) string {
	if accessReturns[value] {
		return value
	}
	return "/admin/access"
}

// attachAccess fills data.AccessPanels with an access section for each
// application the caller can see, for the page at returnTo. It adds nothing
// when the caller has no access to applications, so pages work as before.
func (h *handler) attachAccess(r *http.Request, session domain.Session, returnTo string, data *page) error {
	view, allowed, err := h.accessViewFor(r)
	if err != nil || !allowed {
		return err
	}
	all, err := h.backend.ListAppAccess(r.Context())
	if err != nil {
		return err
	}
	var users []domain.User
	var groups []domain.Group
	methods, err := h.backend.SignInMethods(r.Context())
	if err != nil {
		return err
	}
	data.AccessPanels = map[string]*accessPanel{}
	for _, access := range all {
		if !view.canSee(access.Kind, access.ID) {
			continue
		}
		row := accessRow{AppAccess: access, CanChange: view.canChange(access.Kind, access.ID)}
		panel := &accessPanel{Row: row, CSRF: session.CSRFToken, Return: returnTo, Methods: methodOptions(methods, access.Methods), MethodNames: methodLabels(methods, access.Methods)}
		if row.CanChange {
			if users == nil {
				if users, err = h.backend.ListUsers(r.Context()); err != nil {
					return err
				}
				if groups, err = h.backend.ListGroups(r.Context()); err != nil {
					return err
				}
			}
			assigned := map[string]bool{}
			for _, a := range access.Assignments {
				assigned[a.SubjectKind+":"+a.SubjectID] = true
			}
			for _, group := range groups {
				if !assigned["group:"+group.ID] {
					panel.FreeGroups = append(panel.FreeGroups, group)
				}
			}
			for _, user := range users {
				if !assigned["user:"+user.ID] {
					panel.FreeUsers = append(panel.FreeUsers, user)
				}
			}
		}
		data.AccessPanels[access.Kind+":"+access.ID] = panel
	}
	return nil
}

func kindLabel(kind string) string {
	return map[string]string{domain.AppOIDC: "OIDC", domain.AppSAML: "SAML", domain.AppProxy: "Proxy"}[kind]
}

func requirementLabel(value string) string {
	switch value {
	case domain.AuthMFA:
		return "Two-factor (authenticator code or passkey)"
	case domain.AuthPasskey:
		return "Passkey"
	}
	return "Any sign-in (one factor)"
}

func (h *handler) accessPageData(r *http.Request, view accessView) (page, error) {
	all, err := h.backend.ListAppAccess(r.Context())
	if err != nil {
		return page{}, err
	}
	rows := make([]accessRow, 0, len(all))
	for _, access := range all {
		if view.canSee(access.Kind, access.ID) {
			rows = append(rows, accessRow{AppAccess: access, CanChange: view.canChange(access.Kind, access.ID)})
		}
	}
	users, err := h.backend.ListUsers(r.Context())
	if err != nil {
		return page{}, err
	}
	groups, err := h.backend.ListGroups(r.Context())
	if err != nil {
		return page{}, err
	}
	return page{Title: "Test access", User: &view.session.User, CSRF: view.session.CSRFToken, AccessRows: rows, Users: users, Groups: groups}, nil
}

func (h *handler) accessPage(w http.ResponseWriter, r *http.Request) {
	view, allowed, err := h.accessViewFor(r)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, view.session)
		return
	}
	data, err := h.accessPageData(r, view)
	if err != nil {
		h.internalError(w, err)
		return
	}
	// The access test is read-only, so it is a plain GET that can be bookmarked.
	testUser, testApp := r.URL.Query().Get("test_user"), r.URL.Query().Get("test_app")
	data.AccessTestUser, data.AccessTestApp = testUser, testApp
	if testUser != "" && testApp != "" {
		kind, id, _ := strings.Cut(testApp, ":")
		if !view.canSee(kind, id) {
			data.Error = "Choose an application you can see."
		} else if decision, checkErr := h.backend.CheckAppAccess(r.Context(), testUser, kind, id); checkErr != nil {
			data.Error = checkErr.Error()
		} else {
			data.AccessDecision = &decision
			if len(decision.Methods) > 0 {
				if all, methodsErr := h.backend.SignInMethods(r.Context()); methodsErr == nil {
					data.AccessMethodNames = methodLabels(all, decision.Methods)
				}
			}
			// Whether someone has enrolled a second factor is account information: it needs users.read, which
			// administering one application does not include.
			mayReadUsers, _ := h.backend.HasPermission(r.Context(), view.session.User.ID, "users.read")
			if mayReadUsers {
				if status, statusErr := h.backend.MFAStatus(r.Context(), testUser); statusErr == nil {
					data.MFAStatus = status
				}
			}
			for _, user := range data.Users {
				if user.ID == testUser {
					u := user
					data.DetailUser = &u
				}
			}
			// The released data (email, groups, directory attributes) is account information too.
			data.AccessTestScope = r.URL.Query().Get("test_scope")
			if mayReadUsers && data.DetailUser != nil {
				preview, previewErr := h.previewRelease(r.Context(), *data.DetailUser, kind, id, data.AccessTestScope)
				if previewErr != nil {
					data.Error = "Could not build the data the application receives: " + previewErr.Error()
				} else {
					data.ReleasePreview = preview
				}
			}
		}
	}
	h.render(w, "access.html", data)
}

// accessAction checks the caller may change the application named in the
// form, runs the change and returns to the access page.
func (h *handler) accessAction(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session, kind, id string) error) {
	view, allowed, err := h.accessViewFor(r)
	if err != nil {
		h.internalError(w, err)
		return
	}
	kind, id := r.FormValue("app_kind"), r.FormValue("app_id")
	if !allowed || !validSessionCSRF(r, view.session) || !view.canChange(kind, id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	back := safeAccessReturn(r.FormValue("return"))
	if err = run(view.session, kind, id); err != nil {
		if back != "/admin/access" {
			// The change was made from an application's own page: return there and say why it failed.
			h.flash(w, "Access not changed: "+err.Error())
			http.Redirect(w, r, back+"#"+kind+"-"+id, http.StatusSeeOther)
			return
		}
		data, pageErr := h.accessPageData(r, view)
		if pageErr != nil {
			h.internalError(w, pageErr)
			return
		}
		data.Error = err.Error()
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "access.html", data)
		return
	}
	if kind == domain.AppProxy {
		h.clearProxyCache()
	}
	if msg != "" {
		h.flash(w, msg)
	}
	http.Redirect(w, r, back+"#"+kind+"-"+id, http.StatusSeeOther)
}

func (h *handler) accessSettings(w http.ResponseWriter, r *http.Request) {
	h.accessAction(w, r, "Access settings saved", func(s domain.Session, kind, id string) error {
		return h.backend.SetAppAccessSettings(r.Context(), s.User.ID, kind, id, r.FormValue("restricted") == "true", r.FormValue("requirement"), r.RemoteAddr)
	})
}

func (h *handler) accessAssign(w http.ResponseWriter, r *http.Request) {
	h.accessAction(w, r, "Assignment added", func(s domain.Session, kind, id string) error {
		subjectKind, subjectID, _ := strings.Cut(r.FormValue("subject"), ":")
		if subjectID == "" {
			return fmt.Errorf("choose a user or a group")
		}
		return h.backend.AddAppAssignment(r.Context(), s.User.ID, kind, id, subjectKind, subjectID, r.RemoteAddr)
	})
}

func (h *handler) accessUnassign(w http.ResponseWriter, r *http.Request) {
	h.accessAction(w, r, "Assignment removed", func(s domain.Session, kind, id string) error {
		return h.backend.RemoveAppAssignment(r.Context(), s.User.ID, kind, id, r.FormValue("subject_kind"), r.FormValue("subject_id"), r.RemoteAddr)
	})
}

// accessDelete deletes an application of any kind. The form repeats the
// application's name so a stale or mistaken click cannot delete another one.
func (h *handler) accessDelete(w http.ResponseWriter, r *http.Request) {
	h.accessAction(w, r, "Application deleted", func(s domain.Session, kind, id string) error {
		app, err := h.backend.App(r.Context(), kind, id)
		if err != nil {
			return err
		}
		if strings.TrimSpace(r.FormValue("confirm_name")) != app.Name {
			return fmt.Errorf("type the application name %q to confirm deletion", app.Name)
		}
		switch kind {
		case domain.AppOIDC:
			return h.backend.DeleteOIDCClient(r.Context(), s.User.ID, id, r.RemoteAddr)
		case domain.AppSAML:
			return h.backend.DeleteSAMLServiceProvider(r.Context(), s.User.ID, id, r.RemoteAddr)
		case domain.AppProxy:
			return h.backend.DeleteProxyApp(r.Context(), s.User.ID, id, r.RemoteAddr)
		}
		return fmt.Errorf("unknown application kind")
	})
}

// userDetail shows one user: profile, groups and every application the user
// can use, with the assignment or group that grants it.
func (h *handler) userDetail(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "users.read")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	users, err := h.backend.ListUsers(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	var target *domain.User
	for i := range users {
		if users[i].ID == r.PathValue("id") {
			target = &users[i]
		}
	}
	if target == nil {
		http.NotFound(w, r)
		return
	}
	groups, err := h.backend.UserGroupNames(r.Context(), target.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	decisions, err := h.backend.UserAppAccess(r.Context(), target.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	status, err := h.backend.MFAStatus(r.Context(), target.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	directory, err := h.backend.UserDirectoryAttributes(r.Context(), target.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	canWrite, _ := h.backend.HasPermission(r.Context(), session.User.ID, "users.write")
	review, err := h.backend.UserEmailReview(r.Context(), target.ID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "user_detail.html", page{Title: target.DisplayName, User: &session.User, CSRF: session.CSRFToken, DetailUser: target, DetailGroups: groups, DetailDirectory: directory, UserAccess: decisions, MFAStatus: status, CanWriteUsers: canWrite, EmailReview: review, EmailDelivery: h.emailEnabled(r.Context())})
}

// enforceAppAccess checks a signed-in user against an application's access
// rules and sign-in requirement. It returns false after answering: a denial
// calls deny; an unmet requirement redirects to step-up and back to next, or
// calls deny when the request cannot interact with the user.
func (h *handler) enforceAppAccess(w http.ResponseWriter, r *http.Request, session domain.Session, kind, id, next string, interactive bool, deny func(code, message string)) bool {
	decision, err := h.backend.CheckAppAccess(r.Context(), session.User.ID, kind, id)
	if err != nil {
		h.internalError(w, err)
		return false
	}
	if !decision.Allowed {
		_ = h.backend.Audit(r.Context(), session.User.ID, "app_access.denied", r.RemoteAddr, map[string]any{"app_kind": kind, "app_id": id})
		deny("access_denied", "You do not have access to "+decision.App.Name+". Ask an administrator to assign it to you.")
		return false
	}
	if !methodAllowed(session, decision.Methods) {
		if !interactive {
			deny("login_required", decision.App.Name+" requires another sign-in method.")
			return false
		}
		http.Redirect(w, r, h.methodRedirect(next, kind, id, decision.Methods), http.StatusSeeOther)
		return false
	}
	if requirementMet(session, decision.Requirement) {
		return true
	}
	if !interactive {
		deny("interaction_required", decision.App.Name+" requires a stronger sign-in.")
		return false
	}
	http.Redirect(w, r, stepUpURL(next, decision.Requirement), http.StatusSeeOther)
	return false
}

// tokenAccessAllowed re-checks access when tokens are issued or refreshed, so
// removing a user's access also ends their application's refreshes.
func (h *handler) tokenAccessAllowed(r *http.Request, userID, clientID string) bool {
	decision, err := h.backend.CheckAppAccess(r.Context(), userID, domain.AppOIDC, clientID)
	return err == nil && decision.Allowed
}

// requirementMet reports whether a session's sign-in satisfies an
// application's requirement. A passkey sign-in or passkey step-up counts as
// two-factor; an authenticator code does not count as a passkey.
func requirementMet(session domain.Session, requirement string) bool {
	switch requirement {
	case domain.AuthAny:
		return true
	case domain.AuthMFA:
		return session.MFAAt != nil
	case domain.AuthPasskey:
		return session.MFAAt != nil && session.AuthMethod == "passkey"
	}
	return false
}

// stepUpURL sends the user to step-up authentication for an application's
// requirement and back to next afterwards.
func stepUpURL(next, requirement string) string {
	return "/step-up?" + url.Values{"next": {next}, "require": {requirement}}.Encode()
}

// smtpConfig returns the email settings in effect: those saved in the
// administration interface, otherwise the environment.
func smtpConfig(ctx context.Context, cfgHost, cfgPort, cfgUser, cfgPass, cfgFrom, cfgTLS string, load func(context.Context) (domain.SMTPSettings, error)) (mailer.Config, string, error) {
	saved, err := load(ctx)
	if err != nil {
		return mailer.Config{}, "", err
	}
	if saved.Host != "" {
		return mailer.Config{Host: saved.Host, Port: saved.Port, Username: saved.Username, Password: saved.Password, From: saved.From, TLSMode: saved.TLSMode}, "administration interface", nil
	}
	if cfgHost != "" {
		return mailer.Config{Host: cfgHost, Port: cfgPort, Username: cfgUser, Password: cfgPass, From: cfgFrom, TLSMode: cfgTLS}, "environment", nil
	}
	return mailer.Config{}, "", nil
}

func (h *handler) effectiveSMTP(ctx context.Context) (mailer.Config, string, error) {
	c := h.config
	return smtpConfig(ctx, c.SMTPHost, c.SMTPPort, c.SMTPUsername, c.SMTPPassword, c.SMTPFrom, c.SMTPTLSMode, h.backend.SMTPSettings)
}

// emailEnabled reports whether email can be sent, which turns on password
// recovery and new-location notices. Saved settings are re-read every 30 seconds.
func (h *handler) emailEnabled(ctx context.Context) bool {
	if h.config.SMTPHost != "" {
		return true
	}
	h.smtpMu.Lock()
	defer h.smtpMu.Unlock()
	if !h.smtpCheckedAt.IsZero() && time.Since(h.smtpCheckedAt) < 30*time.Second {
		return h.smtpEnabled
	}
	settings, err := h.backend.SMTPSettings(ctx)
	h.smtpEnabled, h.smtpCheckedAt = err == nil && settings.Host != "", time.Now()
	return h.smtpEnabled
}

// emailAdmin allows only administrators: the settings hold a relay password
// and let NativeSSO send mail in the organization's name.
func (h *handler) emailAdmin(w http.ResponseWriter, r *http.Request, post bool) (domain.Session, bool) {
	session, ok := currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return session, false
	}
	admin, err := h.backend.IsEffectiveAdmin(r.Context(), session.User.ID)
	if err != nil {
		h.internalError(w, err)
		return session, false
	}
	if !admin || (post && !validSessionCSRF(r, session)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return session, false
	}
	return session, true
}

func (h *handler) emailPageData(r *http.Request, session domain.Session) (page, error) {
	saved, err := h.backend.SMTPSettings(r.Context())
	if err != nil {
		return page{}, err
	}
	saved.Password = ""
	_, origin, err := h.effectiveSMTP(r.Context())
	if err != nil {
		return page{}, err
	}
	if saved.Port == "" {
		saved.Port = "587"
	}
	if saved.TLSMode == "" {
		saved.TLSMode = "starttls"
	}
	return page{Title: "Email", User: &session.User, CSRF: session.CSRFToken, SMTP: &saved, SMTPOrigin: origin, SMTPEnvHost: h.config.SMTPHost}, nil
}

func (h *handler) emailPage(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, false)
	if !ok {
		return
	}
	data, err := h.emailPageData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "email.html", data)
}

func (h *handler) emailSave(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, true)
	if !ok {
		return
	}
	settings := domain.SMTPSettings{Host: strings.TrimSpace(r.FormValue("host")), Port: strings.TrimSpace(r.FormValue("port")), Username: strings.TrimSpace(r.FormValue("username")), Password: r.FormValue("password"), From: strings.TrimSpace(r.FormValue("from")), TLSMode: r.FormValue("tls_mode")}
	if r.FormValue("action") == "clear" {
		settings = domain.SMTPSettings{}
	} else {
		if settings.Port == "" {
			settings.Port = "587"
		}
		if settings.Password == "" && settings.Username != "" {
			// A blank password keeps the saved one, as for the other connector secrets.
			// It is kept only while it would still go to the same server over the same protection; otherwise the
			// administrator must type it again (a changed host would otherwise receive the saved SMTP password).
			if saved, err := h.backend.SMTPSettings(r.Context()); err == nil && saved.Username == settings.Username {
				if sameDestination(saved.Host, settings.Host) && saved.Port == settings.Port && saved.TLSMode == settings.TLSMode {
					settings.Password = saved.Password
				}
			}
		}
		if settings.Username == "" {
			settings.Password = ""
		}
		err := validateSMTP(settings)
		if err != nil {
			data, pageErr := h.emailPageData(r, session)
			if pageErr != nil {
				h.internalError(w, pageErr)
				return
			}
			settings.Password = ""
			data.SMTP, data.Error = &settings, err.Error()
			w.WriteHeader(http.StatusBadRequest)
			h.render(w, "email.html", data)
			return
		}
	}
	if err := h.backend.SaveSMTPSettings(r.Context(), session.User.ID, settings, r.RemoteAddr); err != nil {
		h.internalError(w, err)
		return
	}
	h.smtpMu.Lock()
	h.smtpCheckedAt = time.Time{}
	h.smtpMu.Unlock()
	h.flash(w, "Email settings saved")
	http.Redirect(w, r, "/admin/email", http.StatusSeeOther)
}

func validateSMTP(settings domain.SMTPSettings) error {
	if settings.Host == "" {
		return fmt.Errorf("SMTP host is required")
	}
	if settings.From == "" {
		return fmt.Errorf("from address is required")
	}
	var port int
	if _, err := fmt.Sscanf(settings.Port, "%d", &port); err != nil || port < 1 || port > 65535 || fmt.Sprint(port) != settings.Port {
		return fmt.Errorf("port must be a number between 1 and 65535")
	}
	return mailer.Validate(mailer.Config{Host: settings.Host, Port: settings.Port, Username: settings.Username, Password: settings.Password, From: settings.From, TLSMode: settings.TLSMode})
}

// emailTest sends a message right away with the settings in effect, so the
// administrator sees the relay's answer instead of waiting for the worker.
func (h *handler) emailTest(w http.ResponseWriter, r *http.Request) {
	session, ok := h.emailAdmin(w, r, true)
	if !ok {
		return
	}
	data, err := h.emailPageData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !h.connectorTestAllowed(w, session) {
		return
	}
	start := time.Now()
	to := strings.TrimSpace(r.FormValue("to"))
	cfg, _, err := h.effectiveSMTP(r.Context())
	if err == nil && cfg.Host == "" {
		err = fmt.Errorf("email is not configured")
	}
	var sender *mailer.Sender
	if err == nil {
		sender, err = mailer.New(cfg)
	}
	sent := false
	if err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		sent = true
		err = sender.Send(ctx, mailer.Message{To: to, Subject: "NativeSSO test message", Body: "This message confirms that NativeSSO can deliver email.\n"})
	}
	_ = h.backend.Audit(r.Context(), session.User.ID, "smtp.test_sent", r.RemoteAddr, map[string]any{"to": to, "ok": err == nil})
	if err != nil {
		if sent {
			data.Error = "Test message failed: " + h.connectorFailure(r, start, "smtp.test", "", err)
		} else {
			data.Error = "Test message failed: " + err.Error() // the settings themselves, before any connection
		}
		w.WriteHeader(http.StatusBadGateway)
	} else {
		data.SourceMessage = "Test message accepted by the relay for " + to + "."
	}
	h.render(w, "email.html", data)
}
