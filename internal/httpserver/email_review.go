package httpserver

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/store"
)

const emailVerifyCSRFCookie = "nativesso_verify_csrf"

func (h *handler) registerEmailReview() {
	h.mux.HandleFunc("GET /admin/email-verification", h.emailReviewPage)
	h.mux.HandleFunc("POST /admin/email-verification", h.emailReviewAction)
	h.mux.HandleFunc("POST /account/email/verify", h.sendOwnEmailVerification)
	h.mux.HandleFunc("GET /verify-email", h.verifyEmailGet)
	h.mux.HandleFunc("POST /verify-email", h.verifyEmailPost)
}

func (h *handler) emailReviewData(r *http.Request, session domain.Session) (page, error) {
	reviews, err := h.backend.ListEmailReviews(r.Context())
	if err != nil {
		return page{}, err
	}
	canManage, err := h.backend.HasPermission(r.Context(), session.User.ID, "users.write")
	if err != nil {
		return page{}, err
	}
	return page{Title: "Email verification", User: &session.User, CSRF: session.CSRFToken, EmailReviews: reviews, CanManageUsers: canManage, EmailDelivery: h.emailEnabled(r.Context())}, nil
}

func (h *handler) emailReviewPage(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "users.read")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed {
		h.rejectAdmin(w, r, session)
		return
	}
	data, err := h.emailReviewData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "email_review.html", data)
}

// emailReviewAction accepts, denies, resets or sends a verification link for one or more users. It needs
// users.write; an administrator's address can only be handled by an administrator, and nobody can accept their own.
func (h *handler) emailReviewAction(w http.ResponseWriter, r *http.Request) {
	session, allowed, err := h.permission(r, "users.write")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !allowed || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	_ = r.ParseForm()
	action := r.FormValue("action")
	ids := r.Form["user_id"]
	back := "/admin/email-verification"
	if len(ids) == 1 && r.FormValue("return") == "user" {
		back = "/admin/users/" + ids[0]
	}
	var run func(id string) error
	var done string
	switch action {
	case "accept":
		done = "accepted"
		run = func(id string) error {
			return h.backend.SetUserEmailVerified(r.Context(), session.User.ID, id, true, r.RemoteAddr)
		}
	case "deny":
		done = "denied"
		run = func(id string) error { return h.backend.DenyUserEmail(r.Context(), session.User.ID, id, r.RemoteAddr) }
	case "reset":
		done = "reset to not verified"
		run = func(id string) error {
			return h.backend.SetUserEmailVerified(r.Context(), session.User.ID, id, false, r.RemoteAddr)
		}
	case "send":
		done = "sent a verification link"
		if !h.emailEnabled(r.Context()) {
			h.emailReviewFail(w, r, session, back, "Email delivery is not configured. Set it up under Email first.")
			return
		}
		run = func(id string) error {
			return h.backend.SendEmailVerification(r.Context(), session.User.ID, id, h.config.Issuer, r.RemoteAddr)
		}
	default:
		h.emailReviewFail(w, r, session, back, "Choose an action.")
		return
	}
	if len(ids) == 0 {
		h.emailReviewFail(w, r, session, back, "Select at least one user.")
		return
	}
	if len(ids) > 500 {
		h.emailReviewFail(w, r, session, back, "Select at most 500 users at a time.")
		return
	}
	names := map[string]string{}
	if reviews, lerr := h.backend.ListEmailReviews(r.Context()); lerr == nil {
		for _, rv := range reviews {
			names[rv.UserID] = rv.Username
		}
	}
	ok := 0
	var problems []string
	for _, id := range ids {
		err := h.guardAdminTarget(r, session, id)
		if err == nil {
			err = run(id)
		}
		if err != nil {
			name := names[id]
			if name == "" {
				name = "unknown user"
			}
			problems = append(problems, name+": "+err.Error())
			continue
		}
		ok++
	}
	if len(problems) > 0 {
		msg := strings.Join(problems, "; ")
		if ok > 0 {
			msg = fmt.Sprintf("%d %s. Not done for %s", ok, plural(ok, "address", "addresses")+" "+done, msg)
		}
		h.emailReviewFail(w, r, session, back, msg)
		return
	}
	h.flash(w, fmt.Sprintf("%d %s %s", ok, plural(ok, "address", "addresses"), done))
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// emailReviewFail shows the problem on the verification page, or flashes it on the user's page.
func (h *handler) emailReviewFail(w http.ResponseWriter, r *http.Request, session domain.Session, back, problem string) {
	if back != "/admin/email-verification" {
		h.flash(w, problem)
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	data, err := h.emailReviewData(r, session)
	if err != nil {
		h.internalError(w, err)
		return
	}
	data.Error = problem
	w.WriteHeader(http.StatusBadRequest)
	h.render(w, "email_review.html", data)
}

// sendOwnEmailVerification lets a signed-in user ask for a link to their own address. Proving control of the
// mailbox is the only way to verify one's own address: an administrator cannot accept it for themselves.
func (h *handler) sendOwnEmailVerification(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !h.emailEnabled(r.Context()) {
		h.renderAccountSecurityError(w, r, session, "Email delivery is not configured, so no link can be sent. Ask an administrator.")
		return
	}
	if err := h.backend.SendEmailVerification(r.Context(), session.User.ID, session.User.ID, h.config.Issuer, r.RemoteAddr); err != nil {
		h.renderAccountSecurityError(w, r, session, err.Error())
		return
	}
	h.flash(w, "Verification link sent to "+session.User.Email)
	http.Redirect(w, r, "/account/security#profile", http.StatusSeeOther)
}

// verifyEmailGet shows a Confirm button instead of verifying on the GET itself, so mail scanners that open links
// do not use the link up.
func (h *handler) verifyEmailGet(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	email := h.backend.EmailVerificationTokenValid(r.Context(), token)
	if email == "" {
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "verify_email.html", page{Title: "Confirm your email address", Error: "This verification link is invalid or has expired. Ask for a new one from your account page."})
		return
	}
	csrf, err := h.formCSRF(w, r, emailVerifyCSRFCookie, 20*time.Minute)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "verify_email.html", page{Title: "Confirm your email address", CSRF: csrf, Token: token, Notice: email})
}

func (h *handler) verifyEmailPost(w http.ResponseWriter, r *http.Request) {
	if !validDoubleSubmit(r, emailVerifyCSRFCookie) {
		http.Error(w, "invalid CSRF token", http.StatusBadRequest)
		return
	}
	if err := h.backend.ConfirmEmailVerification(r.Context(), r.FormValue("token"), r.RemoteAddr); err != nil {
		if !errors.Is(err, store.ErrEmailLinkInvalid) {
			h.internalError(w, err)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, "verify_email.html", page{Title: "Confirm your email address", Error: err.Error()})
		return
	}
	h.setCookie(w, emailVerifyCSRFCookie, "", -time.Hour, true)
	h.render(w, "verify_email.html", page{Title: "Email address confirmed", EmailConfirmed: true})
}
