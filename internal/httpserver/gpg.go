package httpserver

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"nativesso/internal/domain"
	"nativesso/internal/ldapsource"
	"nativesso/internal/pgp"
)

// gpgPublishRow is one line of the result of publishing keys to a directory.
type gpgPublishRow struct{ Fingerprint, DN, Action, Error string }

// gpgLDAPForm keeps what the administrator typed so a failed request can be corrected. The password is never kept.
type gpgLDAPForm struct {
	SourceID, URL, StartTLS, SkipVerify, CAPEM, BindDN, OIDBase, SchemaStyle, Mode, ContainerDN, TargetDN string
	Fingerprints                                                                                          map[string]bool
}

func (h *handler) gpgPage(r *http.Request, session domain.Session, title string) (page, error) {
	admin, read, _, _, err := h.pkiPerms(r, session)
	data := page{Title: title, User: &session.User, CSRF: session.CSRFToken, CanManagePKI: admin, PKINote: map[bool]string{true: "all", false: ""}[read || admin]}
	if err != nil {
		return data, err
	}
	if data.GPGSettings, err = h.backend.GPGSettings(r.Context()); err != nil {
		return data, err
	}
	if data.GPGUpstreams, err = h.backend.ListGPGUpstreams(r.Context()); err != nil {
		return data, err
	}
	data.GPGAlgorithms = pgp.Algorithms()
	return data, nil
}

func (h *handler) gpgAdmin(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login?next=/admin/pki/gpg", http.StatusSeeOther)
		return
	}
	data, err := h.gpgPage(r, session, "OpenPGP key server")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !data.CanManagePKI && data.PKINote == "" {
		h.rejectAdmin(w, r, session)
		return
	}
	data.GPGQuery = strings.TrimSpace(r.URL.Query().Get("q"))
	if data.GPGKeys, err = h.backend.SearchGPGKeys(r.Context(), data.GPGQuery, 200); err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "gpg.html", data)
}

// gpgAction runs a key server mutation that needs pki.admin and renders the key server page on failure.
func (h *handler) gpgAction(w http.ResponseWriter, r *http.Request, msg string, run func(s domain.Session) error) {
	h.adminAction(w, r, "pki.admin", "gpg.html", "/admin/pki/gpg", msg, func(s domain.Session) (page, error) {
		d, err := h.gpgPage(r, s, "OpenPGP key server")
		d.GPGKeys, _ = h.backend.SearchGPGKeys(r.Context(), "", 200)
		return d, err
	}, run)
}

func (h *handler) gpgSaveSettings(w http.ResponseWriter, r *http.Request) {
	h.gpgAction(w, r, "Key server settings saved", func(s domain.Session) error {
		return h.backend.SetGPGSettings(r.Context(), s.User.ID, domain.GPGSettings{Enabled: r.FormValue("enabled") == "on", UploadPolicy: r.FormValue("upload_policy")}, r.RemoteAddr)
	})
}

func (h *handler) gpgAddUpstream(w http.ResponseWriter, r *http.Request) {
	h.gpgAction(w, r, "Key server rule added", func(s domain.Session) error {
		return h.backend.AddGPGUpstream(r.Context(), s.User.ID, domain.GPGUpstream{Match: r.FormValue("match"), URL: r.FormValue("url"), Mode: r.FormValue("mode")}, r.RemoteAddr)
	})
}

func (h *handler) gpgDeleteUpstream(w http.ResponseWriter, r *http.Request) {
	h.gpgAction(w, r, "Key server rule deleted", func(s domain.Session) error {
		return h.backend.DeleteGPGUpstream(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
	})
}

func (h *handler) gpgImport(w http.ResponseWriter, r *http.Request) {
	h.gpgAction(w, r, "Key imported", func(s domain.Session) error {
		changed, err := h.backend.ImportGPGKeys(r.Context(), s.User.ID, r.FormValue("keytext"), "imported", r.RemoteAddr)
		if err == nil && len(changed) == 0 {
			return errors.New("nothing changed: these keys are already stored (or the copy is older or more limited than the stored one)")
		}
		return err
	})
}

func (h *handler) gpgDelete(w http.ResponseWriter, r *http.Request) {
	h.gpgAction(w, r, "Key removed from the server", func(s domain.Session) error {
		return h.backend.DeleteGPGKey(r.Context(), s.User.ID, r.FormValue("fingerprint"), r.RemoteAddr)
	})
}

// gpgGenerate creates a key pair and shows the private key once. Nothing secret is stored.
func (h *handler) gpgGenerate(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "pki.admin")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fail := func(problem string) {
		data, _ := h.gpgPage(r, session, "OpenPGP key server")
		data.GPGKeys, _ = h.backend.SearchGPGKeys(r.Context(), "", 200)
		data.Error = problem
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "gpg.html", data)
	}
	if r.FormValue("passphrase") != r.FormValue("passphrase2") {
		fail("The two passphrases differ.")
		return
	}
	generated, err := pgp.Generate(pgp.GenerateParams{Algorithm: r.FormValue("algorithm"), Name: r.FormValue("name"), Comment: r.FormValue("comment"),
		Emails: strings.FieldsFunc(r.FormValue("emails"), func(c rune) bool { return c == '\n' || c == ',' || c == ' ' || c == '\r' }), ValidDays: atoi(r.FormValue("valid_days")), Passphrase: r.FormValue("passphrase")})
	if err != nil {
		fail(err.Error())
		return
	}
	data, err := h.gpgPage(r, session, "New OpenPGP key")
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.GPGGenerated = generated
	data.GPGProtected = r.FormValue("passphrase") != ""
	if r.FormValue("publish") == "on" {
		if _, err = h.backend.ImportGPGKeys(r.Context(), session.User.ID, generated.Public, "generated", r.RemoteAddr); err != nil {
			data.Error = "The key was generated but could not be published here: " + err.Error()
		} else {
			data.GPGPublished = true
		}
	}
	_ = h.backend.RecordGPGGenerated(r.Context(), session.User.ID, generated.Info.Fingerprint, r.FormValue("algorithm"), r.RemoteAddr)
	w.Header().Set("Cache-Control", "no-store")
	h.render(w, "gpg_generated.html", data)
}

func (h *handler) gpgDownload(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	data, err := h.gpgPage(r, session, "")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !data.CanManagePKI && data.PKINote == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fp, isASC := trimSuffix(r.PathValue("file"), ".asc")
	if !isASC {
		http.NotFound(w, r)
		return
	}
	key, err := h.backend.GPGKey(r.Context(), fp)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+key.Fingerprint+`.asc"`)
	_, _ = w.Write([]byte(key.Armor))
}

// ---- publishing keys to LDAP with temporary credentials ----

func (h *handler) gpgLDAPData(r *http.Request, session domain.Session) (page, error) {
	data, err := h.gpgPage(r, session, "Publish OpenPGP keys to LDAP")
	if err != nil {
		return data, err
	}
	if data.GPGKeys, err = h.backend.SearchGPGKeys(r.Context(), "", 500); err != nil {
		return data, err
	}
	data.LDAPSources, _ = h.backend.ListLDAPSources(r.Context())
	data.GPGForm = gpgLDAPForm{StartTLS: "on", OIDBase: ldapsource.DefaultGPGOIDBase, SchemaStyle: "openldap", Mode: "container", Fingerprints: map[string]bool{}}
	return data, nil
}

func (h *handler) gpgLDAPPage(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "pki.admin")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.gpgLDAPData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "gpg_ldap.html", data)
}

// gpgLDAPAction tests the connection, installs the schema, or publishes keys. The directory account and password
// come with the request and are used only for it.
func (h *handler) gpgLDAPAction(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "pki.admin")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data, err := h.gpgLDAPData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	_ = r.ParseForm()
	form := gpgLDAPForm{SourceID: r.FormValue("source_id"), URL: strings.TrimSpace(r.FormValue("url")), StartTLS: r.FormValue("starttls"), SkipVerify: r.FormValue("skip_verify"), CAPEM: r.FormValue("ca_pem"),
		BindDN: strings.TrimSpace(r.FormValue("bind_dn")), OIDBase: strings.TrimSpace(r.FormValue("oid_base")), SchemaStyle: r.FormValue("schema_style"), Mode: r.FormValue("mode"),
		ContainerDN: strings.TrimSpace(r.FormValue("container_dn")), TargetDN: strings.TrimSpace(r.FormValue("target_dn")), Fingerprints: map[string]bool{}}
	for _, fp := range r.Form["fp"] {
		form.Fingerprints[fp] = true
	}
	// Start from an existing source's address and trust settings when none were typed.
	if form.SourceID != "" && form.URL == "" {
		for _, s := range data.LDAPSources {
			if s.ID == form.SourceID {
				form.URL, form.CAPEM = s.URL, s.CAPEM
				if s.StartTLS {
					form.StartTLS = "on"
				} else {
					form.StartTLS = ""
				}
				if form.ContainerDN == "" {
					form.ContainerDN = s.BaseDN
				}
			}
		}
	}
	data.GPGForm = form
	conn := ldapsource.GPGLDAP{URL: form.URL, StartTLS: form.StartTLS == "on", InsecureSkipVerify: form.SkipVerify == "on", CAPEM: form.CAPEM, BindDN: form.BindDN, Password: r.FormValue("password"), OIDBase: form.OIDBase}
	status := http.StatusOK
	fail := func(err error) { data.Error = err.Error(); status = http.StatusBadRequest }
	switch r.FormValue("action") {
	case "test":
		state, err := ldapsource.TestGPGConnection(conn)
		if err != nil {
			fail(err)
			break
		}
		data.GPGSchema = &state
		data.GPGMessage = "Connected and signed in."
	case "install":
		msg, err := ldapsource.InstallGPGSchema(conn, form.SchemaStyle)
		if err != nil {
			fail(err)
			break
		}
		data.GPGMessage = msg
		if state, err := ldapsource.TestGPGConnection(conn); err == nil {
			data.GPGSchema = &state
		}
		_ = h.backend.RecordGPGLDAP(r.Context(), session.User.ID, "schema_installed", form.URL, 0, r.RemoteAddr)
	case "publish":
		var keys []domain.GPGKey
		for _, k := range data.GPGKeys {
			if form.Fingerprints[k.Fingerprint] {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 {
			fail(errors.New("select at least one key"))
			break
		}
		target := ldapsource.GPGPublish{}
		if form.Mode == "attach" {
			target.TargetDN = form.TargetDN
		} else {
			target.ContainerDN = form.ContainerDN
		}
		results, err := ldapsource.PublishGPGKeys(conn, target, keys)
		if err != nil {
			fail(err)
			break
		}
		failed := 0
		for _, res := range results {
			row := gpgPublishRow{Fingerprint: res.Fingerprint, DN: res.DN, Action: res.Action}
			if res.Err != nil {
				row.Error = res.Err.Error()
				failed++
			}
			data.GPGPublishRows = append(data.GPGPublishRows, row)
		}
		_ = h.backend.RecordGPGLDAP(r.Context(), session.User.ID, "published", form.URL, len(results)-failed, r.RemoteAddr)
		data.GPGMessage = "Published " + strconv.Itoa(len(results)-failed) + " of " + strconv.Itoa(len(results)) + " key(s)."
	default:
		fail(errors.New("unknown action"))
	}
	w.WriteHeader(status)
	h.render(w, "gpg_ldap.html", data)
}
