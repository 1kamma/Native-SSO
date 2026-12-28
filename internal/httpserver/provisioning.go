package httpserver

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"nativesso/internal/domain"
)

// Provisioning to applications through SCIM (see store/app_scim.go). The page lists the applications the administrator can
// see and, for those they may change, the settings and the actions: test the connection, preview the plan, sync now, remove.

type provisioningRow struct {
	App       domain.AppRef
	Target    domain.AppSCIMTarget
	CanChange bool
	Plan      *domain.AppSCIMPlan
	Failures  []domain.AppSCIMFailure
}

func (h *handler) registerProvisioning() {
	h.mux.HandleFunc("GET /admin/provisioning", h.provisioningPage)
	h.mux.HandleFunc("POST /admin/provisioning/save", h.provisioningSave)
	h.mux.HandleFunc("POST /admin/provisioning/test", h.provisioningTest)
	h.mux.HandleFunc("POST /admin/provisioning/preview", h.provisioningPreview)
	h.mux.HandleFunc("POST /admin/provisioning/sync", h.provisioningSync)
	h.mux.HandleFunc("POST /admin/provisioning/clear", h.provisioningClear)
}

// provisioningData builds the page for what the administrator may see. plan and notice describe the action just taken on one application.
func (h *handler) provisioningData(r *http.Request, view accessView, planFor string, plan *domain.AppSCIMPlan) (page, error) {
	apps, err := h.backend.ListApps(r.Context())
	if err != nil {
		return page{}, err
	}
	targets, err := h.backend.ListAppSCIMTargets(r.Context())
	if err != nil {
		return page{}, err
	}
	var rows []provisioningRow
	for _, app := range apps {
		if !view.canSee(app.Kind, app.ID) {
			continue
		}
		key := app.Kind + ":" + app.ID
		row := provisioningRow{App: app, Target: targets[key], CanChange: view.canChange(app.Kind, app.ID)}
		if row.Target.AppID == "" {
			row.Target = domain.AppSCIMTarget{AppKind: app.Kind, AppID: app.ID, RemoveAction: "deactivate"}
		}
		if key == planFor {
			row.Plan = plan
		}
		if row.Target.Failing > 0 {
			row.Failures, _ = h.backend.AppSCIMFailures(r.Context(), app.Kind, app.ID)
		}
		rows = append(rows, row)
	}
	return page{Title: "Provisioning", User: &view.session.User, CSRF: view.session.CSRFToken, Provisioning: rows}, nil
}

func (h *handler) provisioningPage(w http.ResponseWriter, r *http.Request) {
	view, allowed, err := h.accessViewFor(r)
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, view.session)
		return
	}
	data, err := h.provisioningData(r, view, "", nil)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "provisioning.html", data)
}

// provisioningAction runs one action on one application the administrator may change, then shows the page again with the
// outcome (or redirects when there is nothing to show).
func (h *handler) provisioningAction(w http.ResponseWriter, r *http.Request, redirect string, run func(kind, id string) (*domain.AppSCIMPlan, string, error)) {
	view, allowed, err := h.accessViewFor(r)
	if err != nil {
		h.internalError(w, err)
		return
	}
	kind, id, _ := strings.Cut(r.FormValue("app"), ":")
	if !allowed || !validSessionCSRF(r, view.session) || !view.canChange(kind, id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	plan, notice, runErr := run(kind, id)
	if runErr == nil && redirect != "" {
		h.flash(w, notice)
		http.Redirect(w, r, redirect, http.StatusSeeOther)
		return
	}
	data, dataErr := h.provisioningData(r, view, kind+":"+id, plan)
	if dataErr != nil {
		h.internalError(w, dataErr)
		return
	}
	if runErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		data.Error = runErr.Error()
	} else {
		data.Notice = notice
	}
	h.render(w, "provisioning.html", data)
}

func (h *handler) provisioningSave(w http.ResponseWriter, r *http.Request) {
	h.provisioningAction(w, r, "/admin/provisioning", func(kind, id string) (*domain.AppSCIMPlan, string, error) {
		session, _ := currentSession(r)
		err := h.backend.SaveAppSCIMTarget(r.Context(), session.User.ID, kind, id, r.FormValue("base_url"), r.FormValue("token"), r.FormValue("enabled") == "on", r.FormValue("remove_action"), r.RemoteAddr)
		return nil, "Provisioning settings saved", err
	})
}

func (h *handler) provisioningTest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	h.provisioningAction(w, r, "", func(kind, id string) (*domain.AppSCIMPlan, string, error) {
		if session, ok := currentSession(r); ok && !h.connectorAllow(session.User.ID) {
			return nil, "", fmt.Errorf("too many connection tests; wait a moment")
		}
		msg, err := h.backend.TestAppSCIMTarget(r.Context(), kind, id)
		if err != nil {
			return nil, "", errors.New(h.connectorFailure(r, start, "provisioning.test", "", err))
		}
		return nil, msg, nil
	})
}

func (h *handler) provisioningPreview(w http.ResponseWriter, r *http.Request) {
	h.provisioningAction(w, r, "", func(kind, id string) (*domain.AppSCIMPlan, string, error) {
		if err := h.requireUsersRead(r); err != nil {
			return nil, "", err
		}
		start := time.Now()
		if session, ok := currentSession(r); ok && !h.connectorAllow(session.User.ID) {
			return nil, "", fmt.Errorf("too many connection tests; wait a moment")
		}
		plan, err := h.backend.PreviewAppSCIM(r.Context(), kind, id)
		if err != nil {
			return nil, "", errors.New(h.connectorFailure(r, start, "provisioning.preview", "", err))
		}
		return &plan, "This is what the next synchronization would do. Nothing was sent.", nil
	})
}

func (h *handler) provisioningSync(w http.ResponseWriter, r *http.Request) {
	h.provisioningAction(w, r, "", func(kind, id string) (*domain.AppSCIMPlan, string, error) {
		if err := h.requireUsersRead(r); err != nil {
			return nil, "", err
		}
		start := time.Now()
		if session, ok := currentSession(r); ok && !h.connectorAllow(session.User.ID) {
			return nil, "", fmt.Errorf("too many connection tests; wait a moment")
		}
		plan, err := h.backend.SyncAppSCIMNow(r.Context(), kind, id)
		if err != nil {
			return nil, "", errors.New(h.connectorFailure(r, start, "provisioning.sync", "", err))
		}
		return &plan, "Synchronized.", nil
	})
}

func (h *handler) provisioningClear(w http.ResponseWriter, r *http.Request) {
	h.provisioningAction(w, r, "/admin/provisioning", func(kind, id string) (*domain.AppSCIMPlan, string, error) {
		session, _ := currentSession(r)
		return nil, "Provisioning settings removed", h.backend.ClearAppSCIMTarget(r.Context(), session.User.ID, kind, id, r.RemoteAddr)
	})
}

// requireUsersRead guards the actions that return the usernames in a provisioning plan: listing users needs
// users.read, and applications.write alone must not be a way around that.
func (h *handler) requireUsersRead(r *http.Request) error {
	session, ok := currentSession(r)
	if !ok {
		return fmt.Errorf("sign in again")
	}
	if allowed, err := h.backend.HasPermission(r.Context(), session.User.ID, "users.read"); err != nil || !allowed {
		return fmt.Errorf("this action lists users and needs the users.read permission")
	}
	return nil
}
