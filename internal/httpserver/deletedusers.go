package httpserver

import (
	"fmt"
	"net/http"
	"strconv"

	"nativesso/internal/domain"
)

func (h *handler) deletedUsersPage(r *http.Request, session domain.Session) (page, error) {
	missing, err := h.backend.ListMissingLDAPUsers(r.Context())
	if err != nil {
		return page{}, err
	}
	holds, err := h.backend.ListLDAPSyncHolds(r.Context())
	if err != nil {
		return page{}, err
	}
	canManage, err := h.backend.HasPermission(r.Context(), session.User.ID, "users.write")
	if err != nil {
		return page{}, err
	}
	return page{Title: "Deleted users", User: &session.User, CSRF: session.CSRFToken, MissingUsers: missing, SyncHolds: holds, CanManageUsers: canManage}, nil
}

func (h *handler) deletedUsers(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "users.read")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.deletedUsersPage(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "deleted_users.html", data)
}

// deletedUserAction runs a change to a listed user (users.write, CSRF) and returns to the list.
func (h *handler) deletedUserAction(w http.ResponseWriter, r *http.Request, done func() string, run func(session domain.Session) error) {
	session, allowed, err := h.permission(r, "users.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err = run(session); err != nil {
		data, pageErr := h.deletedUsersPage(r, session)
		if pageErr != nil {
			h.internalError(w, pageErr)
			return
		}
		data.Error = err.Error()
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "deleted_users.html", data)
		return
	}
	h.flash(w, done())
	http.Redirect(w, r, "/admin/deleted-users", http.StatusSeeOther)
}

func (h *handler) deletedUserDisable(w http.ResponseWriter, r *http.Request) {
	h.deletedUserAction(w, r, func() string { return "Account disabled" }, func(s domain.Session) error {
		return h.backend.DisableMissingLDAPUser(r.Context(), s.User.ID, r.FormValue("source_id"), r.FormValue("user_id"), r.RemoteAddr)
	})
}

func (h *handler) deletedUsersDisableAll(w http.ResponseWriter, r *http.Request) {
	count := 0
	h.deletedUserAction(w, r, func() string { return fmt.Sprintf("%d accounts disabled", count) }, func(s domain.Session) error {
		var err error
		count, err = h.backend.DisableAllMissingLDAPUsers(r.Context(), s.User.ID, r.FormValue("source_id"), r.RemoteAddr)
		return err
	})
}

func (h *handler) deletedUserDismiss(w http.ResponseWriter, r *http.Request) {
	h.deletedUserAction(w, r, func() string { return "Removed from the list" }, func(s domain.Session) error {
		return h.backend.DismissMissingLDAPUser(r.Context(), s.User.ID, r.FormValue("source_id"), r.FormValue("user_id"), r.RemoteAddr)
	})
}

func (h *handler) deletedUserDelete(w http.ResponseWriter, r *http.Request) {
	h.deletedUserAction(w, r, func() string { return "Account deleted" }, func(s domain.Session) error {
		return h.backend.DeleteMissingLDAPUser(r.Context(), s.User.ID, r.FormValue("source_id"), r.FormValue("user_id"), r.RemoteAddr)
	})
}

// saveLDAPSyncOptions stores what a synchronization does with users that disappeared from the directory.
func (h *handler) saveLDAPSyncOptions(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "ldap.manage")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id := r.FormValue("source_id")
	percent, convErr := strconv.Atoi(r.FormValue("guard_percent"))
	if convErr != nil {
		percent = 0
	}
	if err = h.backend.SaveLDAPSyncOptions(r.Context(), session.User.ID, id, r.FormValue("deactivate_missing") != "false", percent, r.RemoteAddr); err != nil {
		source, getErr := h.backend.LDAPSource(r.Context(), id)
		if getErr != nil {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "source_edit.html", page{Title: "Edit LDAP source", User: &session.User, CSRF: session.CSRFToken, EditLDAPSource: &source, Error: err.Error()})
		return
	}
	h.flash(w, "Saved")
	http.Redirect(w, r, fmt.Sprintf("/admin/sources/ldap/%s", id), http.StatusSeeOther)
}
