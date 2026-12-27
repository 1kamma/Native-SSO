package httpserver

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/pgp"
	"nativesso/internal/ratelimit"
	"nativesso/internal/safehttp"
)

// The OpenPGP key server speaks HKP (draft-gallagher-openpgp-hkp), the protocol gpg --keyserver, Thunderbird,
// Enigmail, Sequoia and most OpenPGP software use:
//
//	GET  /pks/lookup?op=get|index|vindex&search=<0xFINGERPRINT | key id | text>[&options=mr]
//	POST /pks/add   keytext=<armored public key>
//
// Both are served on the normal HTTPS port, so clients use hkps://<server>.

const gpgMaxUpload = 1 << 20

func (h *handler) registerGPG() {
	h.mux.HandleFunc("GET /pks/lookup", h.hkpLookup)
	h.mux.HandleFunc("POST /pks/add", h.hkpAdd)
	h.mux.HandleFunc("GET /admin/pki/gpg", h.gpgAdmin)
	h.mux.HandleFunc("POST /admin/pki/gpg/settings", h.gpgSaveSettings)
	h.mux.HandleFunc("POST /admin/pki/gpg/upstream", h.gpgAddUpstream)
	h.mux.HandleFunc("POST /admin/pki/gpg/upstream/delete", h.gpgDeleteUpstream)
	h.mux.HandleFunc("POST /admin/pki/gpg/generate", h.gpgGenerate)
	h.mux.HandleFunc("POST /admin/pki/gpg/import", h.gpgImport)
	h.mux.HandleFunc("POST /admin/pki/gpg/delete", h.gpgDelete)
	h.mux.HandleFunc("GET /admin/pki/gpg/key/{file}", h.gpgDownload)
	h.mux.HandleFunc("GET /admin/pki/gpg/ldap", h.gpgLDAPPage)
	h.mux.HandleFunc("POST /admin/pki/gpg/ldap", h.gpgLDAPAction)
}

var emailDomainPattern = regexp.MustCompile(`@([A-Za-z0-9][A-Za-z0-9.-]*)`)

// ruleApplies reports whether an upstream rule covers a search.
func ruleApplies(u domain.GPGUpstream, search string) bool {
	if u.Match == "*" {
		return true
	}
	for _, m := range emailDomainPattern.FindAllStringSubmatch(search, -1) {
		d := strings.ToLower(strings.TrimRight(m[1], "."))
		if d == u.Match || strings.HasSuffix(d, "."+u.Match) {
			return true
		}
	}
	return false
}

func hkpEnabled(h *handler, w http.ResponseWriter, r *http.Request) (domain.GPGSettings, bool) {
	settings, err := h.backend.GPGSettings(r.Context())
	if err != nil {
		h.internalError(w, err)
		return settings, false
	}
	if !settings.Enabled {
		http.NotFound(w, r)
		return settings, false
	}
	return settings, true
}

func (h *handler) hkpLookup(w http.ResponseWriter, r *http.Request) {
	if _, ok := hkpEnabled(h, w, r); !ok {
		return
	}
	q := r.URL.Query()
	op, search := q.Get("op"), strings.TrimSpace(q.Get("search"))
	if op != "get" && op != "index" && op != "vindex" {
		http.Error(w, "operation not implemented", http.StatusNotImplemented)
		return
	}
	if search == "" {
		http.Error(w, "missing search", http.StatusBadRequest)
		return
	}
	if len(search) > 256 {
		http.Error(w, "search too long", http.StatusBadRequest)
		return
	}
	rules, err := h.backend.ListGPGUpstreams(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	for _, rule := range rules {
		if rule.Mode == "redirect" && ruleApplies(rule, search) {
			http.Redirect(w, r, rule.URL+"/pks/lookup?"+r.URL.RawQuery, http.StatusFound)
			return
		}
	}
	keys, err := h.backend.SearchGPGKeys(r.Context(), search, 50)
	if err != nil {
		h.internalError(w, err)
		return
	}
	machine := q.Get("options") == "mr" || strings.Contains(q.Get("options"), "mr")
	if len(keys) == 0 {
		for _, rule := range rules {
			if rule.Mode != "proxy" || !ruleApplies(rule, search) {
				continue
			}
			if h.hkpProxy(w, r.Context(), rule, op, search, machine) {
				return
			}
		}
		http.Error(w, "no keys found", http.StatusNotFound)
		return
	}
	h.hkpRespond(w, op, machine, keys)
}

func (h *handler) hkpRespond(w http.ResponseWriter, op string, machine bool, keys []domain.GPGKey) {
	w.Header().Set("Cache-Control", "no-cache")
	if op == "get" {
		w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
		for _, k := range keys {
			_, _ = io.WriteString(w, k.Armor)
		}
		return
	}
	if machine {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "info:1:%d\n", len(keys))
		for _, k := range keys {
			flags := ""
			if k.Revoked {
				flags += "r"
			}
			if k.Expires != nil && k.Expires.Before(time.Now()) {
				flags += "e"
			}
			exp := ""
			if k.Expires != nil {
				exp = fmt.Sprint(k.Expires.Unix())
			}
			fmt.Fprintf(w, "pub:%s:%d:%d:%d:%s:%s\n", k.Fingerprint, hkpAlgoNumber(k.Algo), k.Bits, k.Created.Unix(), exp, flags)
			for _, uid := range k.UIDs {
				fmt.Fprintf(w, "uid:%s:%d::\n", url.PathEscape(uid), k.Created.Unix())
			}
		}
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>Public key server</title></head><body><h1>Search results</h1><pre>")
	for _, k := range keys {
		fmt.Fprintf(w, "pub  %s %d  <a href=\"/pks/lookup?op=get&amp;search=0x%s\">%s</a>\n", html.EscapeString(k.Algo), k.Bits, k.Fingerprint, k.KeyID)
		for _, uid := range k.UIDs {
			fmt.Fprintf(w, "     %s\n", html.EscapeString(uid))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprint(w, "</pre></body></html>")
}

// hkpAlgoNumber maps an algorithm name to the OpenPGP number HKP machine-readable output uses.
func hkpAlgoNumber(name string) int {
	switch {
	case strings.HasPrefix(name, "RSA"):
		return 1
	case strings.HasPrefix(name, "ElGamal"):
		return 16
	case strings.HasPrefix(name, "DSA"):
		return 17
	case strings.HasPrefix(name, "ECDH"):
		return 18
	case strings.HasPrefix(name, "ECDSA"):
		return 19
	case strings.HasPrefix(name, "EdDSA"):
		return 22
	case strings.HasPrefix(name, "Ed25519"):
		return 27
	case strings.HasPrefix(name, "Ed448"):
		return 28
	}
	return 0
}

const gpgProxyLimit = 4 << 20

// hkpProxy asks another key server and answers with what it returned, after reading it back: keys are parsed and
// re-armored and index lines are rebuilt, so the other server can only supply key data, never arbitrary content.
func (h *handler) hkpProxy(w http.ResponseWriter, ctx context.Context, rule domain.GPGUpstream, op, search string, machine bool) bool {
	upstreamOp := op
	query := url.Values{"op": {upstreamOp}, "search": {search}}
	if op != "get" {
		query.Set("options", "mr")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rule.URL+"/pks/lookup?"+query.Encode(), nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "NativeSSO-keyserver")
	resp, err := safehttp.New(10 * time.Second).Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, gpgProxyLimit))
	if err != nil || len(body) == 0 {
		return false
	}
	if op == "get" {
		infos, err := pgp.Parse(string(body))
		if err != nil {
			return false
		}
		w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		for _, k := range infos {
			_, _ = io.WriteString(w, k.Armor)
		}
		return true
	}
	var lines []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "info:") || strings.HasPrefix(line, "pub:") || strings.HasPrefix(line, "uid:") {
			lines = append(lines, line)
		}
	}
	if len(lines) < 2 {
		return false
	}
	w.Header().Set("Cache-Control", "no-cache")
	if machine {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, strings.Join(lines, "\n")+"\n")
		return true
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>Public key server</title></head><body><h1>Search results (from "+html.EscapeString(rule.URL)+")</h1><pre>")
	for _, line := range lines {
		f := strings.Split(line, ":")
		switch f[0] {
		case "pub":
			if len(f) > 1 {
				fmt.Fprintf(w, "pub  %s\n", html.EscapeString(f[1]))
			}
		case "uid":
			if len(f) > 1 {
				uid, _ := url.PathUnescape(f[1])
				fmt.Fprintf(w, "     %s\n", html.EscapeString(uid))
			}
		}
	}
	fmt.Fprint(w, "</pre></body></html>")
	return true
}

// Public uploads share a process-wide quota without storing client identities.
func (h *handler) allowPublicUpload(now time.Time) bool {
	h.uploadMu.Lock()
	defer h.uploadMu.Unlock()
	if now.Sub(h.uploadWindow) >= time.Minute {
		h.uploadWindow = now
		h.uploadCount = 0
	}
	if h.uploadCount >= 30 {
		return false
	}
	h.uploadCount++
	return true
}

func (h *handler) hkpAdd(w http.ResponseWriter, r *http.Request) {
	settings, ok := hkpEnabled(h, w, r)
	if !ok {
		return
	}
	if settings.UploadPolicy != "anyone" {
		http.Error(w, "this key server does not accept uploads; ask an administrator to add your key", http.StatusForbidden)
		return
	}
	// One client cannot use up the shared quota for everyone (CR-9): each address, and each /48, has its own small
	// allowance first. The shared quota stays as the overall ceiling.
	client := ratelimit.ClientKey(r.RemoteAddr)
	if !h.limiter.Allow("hkp-upload|"+client, 10, 10.0/60) || (ratelimit.CoarseKey(r.RemoteAddr) != "" && !h.limiter.Allow("hkp-upload|"+ratelimit.CoarseKey(r.RemoteAddr), 40, 40.0/60)) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "upload quota reached for your address", http.StatusTooManyRequests)
		return
	}
	if !h.allowPublicUpload(time.Now()) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "upload quota reached", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, gpgMaxUpload+4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "request too large or malformed", http.StatusRequestEntityTooLarge)
		return
	}
	text := r.PostFormValue("keytext")
	if text == "" {
		http.Error(w, "missing keytext", http.StatusBadRequest)
		return
	}
	changed, err := h.backend.ImportGPGKeys(r.Context(), "", text, "uploaded", r.RemoteAddr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!doctype html><html><body><h1>Key block added</h1><p>%d key(s) added or updated.</p></body></html>", len(changed))
}
