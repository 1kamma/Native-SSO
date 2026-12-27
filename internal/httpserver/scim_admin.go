package httpserver

import (
	"fmt"
	"net/http"
	"time"

	"nativesso/internal/domain"
)

func (h *handler) scimAdminData(r *http.Request, session domain.Session) (page, error) {
	sources, err := h.backend.ListSCIMSources(r.Context())
	return page{Title: "SCIM", User: &session.User, CSRF: session.CSRFToken, SCIMSources: sources, SCIMBase: h.scimBase(), SCIMEnabled: h.config.SCIMEnabled}, err
}

func (h *handler) scimAdmin(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "scim.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.scimAdminData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "scim.html", data)
}

func (h *handler) scimAction(w http.ResponseWriter, r *http.Request, msg string, run func(session domain.Session) error) {
	h.adminAction(w, r, "scim.manage", "scim.html", "/admin/scim", msg, func(s domain.Session) (page, error) { return h.scimAdminData(r, s) }, run)
}

func (h *handler) scimSourceCreate(w http.ResponseWriter, r *http.Request) {
	h.scimAction(w, r, "SCIM source created", func(s domain.Session) error {
		return h.backend.CreateSCIMSource(r.Context(), s.User.ID, r.FormValue("name"), r.FormValue("base_url"), r.FormValue("token"), r.RemoteAddr)
	})
}

func (h *handler) scimSourceStatus(w http.ResponseWriter, r *http.Request) {
	h.scimAction(w, r, "SCIM source updated", func(s domain.Session) error {
		return h.backend.SetSCIMSourceActive(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("active") == "true", r.RemoteAddr)
	})
}

func (h *handler) scimSourceDelete(w http.ResponseWriter, r *http.Request) {
	h.scimAction(w, r, "SCIM source deleted", func(s domain.Session) error {
		return h.backend.DeleteSCIMSource(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
	})
}

func (h *handler) scimSourceSync(w http.ResponseWriter, r *http.Request) {
	h.scimAction(w, r, "Directory synchronised", func(s domain.Session) error {
		_, err := h.backend.SyncSCIMSourceNow(r.Context(), r.FormValue("id"))
		if err != nil {
			return fmt.Errorf("synchronization failed: %w", err)
		}
		return nil
	})
}

func (h *handler) scimSourceTest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	h.scimAction(w, r, "Connection test passed", func(s domain.Session) error {
		if !h.limiter.Allow("connector-test|"+s.User.ID, 10, 10.0/60) {
			return fmt.Errorf("too many connection tests; wait a moment")
		}
		if _, _, err := h.backend.TestSCIMSource(r.Context(), r.FormValue("id")); err != nil {
			return fmt.Errorf("connection test failed: %s", h.connectorFailure(r, start, "scim.test", err))
		}
		return nil
	})
}
