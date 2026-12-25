package httpserver

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/pki"
	"nativesso/internal/store"
)

// pkiCertInfo is one certificate shown by the inspector.
type pkiCertInfo struct {
	Subject, Issuer, Serial, NotBefore, NotAfter, KeyAlgo, Usages, SANs, Extensions, SelfSigned, Trust string
	IsCA                                                                                               bool
}

func (h *handler) registerPKI() {
	h.mux.HandleFunc("GET /pki/crl/{file}", h.pkiCRL)
	h.mux.HandleFunc("POST /pki/ocsp/{id}", h.pkiOCSPPost)
	h.mux.HandleFunc("GET /pki/ocsp/{id}/{request}", h.pkiOCSPGet)
	h.mux.HandleFunc("GET /pki/ca/{file}", h.pkiCACert)
	h.mux.HandleFunc("GET /pki/chain/{file}", h.pkiChain)
	h.mux.HandleFunc("GET /pki/bundle.pem", h.pkiBundle)
	h.mux.HandleFunc("GET /admin/pki", h.pkiAdmin)
	h.mux.HandleFunc("POST /admin/pki/ca", h.pkiCreateCA)
	h.mux.HandleFunc("POST /admin/pki/ca/status", h.pkiCAStatus)
	h.mux.HandleFunc("POST /admin/pki/oid", h.pkiCreateOID)
	h.mux.HandleFunc("POST /admin/pki/oid/delete", h.pkiDeleteOID)
	h.mux.HandleFunc("POST /admin/pki/profile", h.pkiCreateProfile)
	h.mux.HandleFunc("GET /admin/pki/requests", h.pkiRequests)
	h.mux.HandleFunc("POST /admin/pki/requests", h.pkiSubmit)
	h.mux.HandleFunc("POST /admin/pki/requests/approve", h.pkiApprove)
	h.mux.HandleFunc("POST /admin/pki/requests/reject", h.pkiReject)
	h.mux.HandleFunc("GET /admin/pki/certificates", h.pkiCertificates)
	h.mux.HandleFunc("GET /admin/pki/certificates/{file}", h.pkiDownload)
	h.mux.HandleFunc("POST /admin/pki/certificates/revoke", h.pkiRevoke)
	h.mux.HandleFunc("GET /admin/pki/inspect", h.pkiInspectPage)
	h.mux.HandleFunc("POST /admin/pki/inspect", h.pkiInspect)
}

func trimSuffix(file, suffix string) (string, bool) {
	return strings.TrimSuffix(file, suffix), strings.HasSuffix(file, suffix)
}

// ---- public revocation and trust endpoints ----

const crlCacheLifetime = 5 * time.Minute

type crlCacheEntry struct {
	der []byte
	at  time.Time
}

// cachedCRL serves a signed CRL for a few minutes. The endpoint is public and every signing decrypts the CA key
// and takes the next CRL number; a revocation through the console clears the cache.
func (h *handler) cachedCRL(ctx context.Context, caID string) ([]byte, error) {
	h.crlMu.Lock()
	if e, ok := h.crlCache[caID]; ok && time.Since(e.at) < crlCacheLifetime {
		h.crlMu.Unlock()
		return e.der, nil
	}
	h.crlMu.Unlock()
	der, err := h.backend.GenerateCRL(ctx, caID)
	if err != nil {
		return nil, err
	}
	h.crlMu.Lock()
	if h.crlCache == nil || len(h.crlCache) > 256 {
		h.crlCache = map[string]crlCacheEntry{}
	}
	h.crlCache[caID] = crlCacheEntry{der, time.Now()}
	h.crlMu.Unlock()
	return der, nil
}

func (h *handler) clearCRLCache() { h.crlMu.Lock(); h.crlCache = nil; h.crlMu.Unlock() }

func (h *handler) pkiCRL(w http.ResponseWriter, r *http.Request) {
	id, ok := trimSuffix(r.PathValue("file"), ".crl")
	if !ok {
		http.NotFound(w, r)
		return
	}
	der, err := h.cachedCRL(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(der)
}

func (h *handler) answerOCSP(w http.ResponseWriter, r *http.Request, id string, req []byte) {
	der, err := h.backend.OCSP(r.Context(), id, req)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(der)
}

func (h *handler) pkiOCSPPost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if err != nil || len(body) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	h.answerOCSP(w, r, r.PathValue("id"), body)
}

func (h *handler) pkiOCSPGet(w http.ResponseWriter, r *http.Request) {
	raw, err := base64.StdEncoding.DecodeString(r.PathValue("request"))
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(r.PathValue("request"))
	}
	if err != nil || len(raw) == 0 || len(raw) > 8192 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	h.answerOCSP(w, r, r.PathValue("id"), raw)
}

func (h *handler) pkiCACert(w http.ResponseWriter, r *http.Request) {
	id, ok := trimSuffix(r.PathValue("file"), ".crt")
	if !ok {
		http.NotFound(w, r)
		return
	}
	pemText, err := h.backend.CACertPEM(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	_, _ = w.Write(block.Bytes)
}

func (h *handler) pkiChain(w http.ResponseWriter, r *http.Request) {
	id, ok := trimSuffix(r.PathValue("file"), ".pem")
	if !ok {
		http.NotFound(w, r)
		return
	}
	chain, err := h.backend.CAChainPEM(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	_, _ = w.Write([]byte(chain))
}

func (h *handler) pkiBundle(w http.ResponseWriter, r *http.Request) {
	bundle, err := h.backend.TrustBundlePEM(r.Context())
	if err != nil {
		h.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="trust-bundle.pem"`)
	_, _ = w.Write([]byte(bundle))
}

// ---- administration ----

func (h *handler) pkiPerms(r *http.Request, session domain.Session) (admin, read, approve, request bool, err error) {
	for name, dst := range map[string]*bool{"pki.admin": &admin, "pki.read": &read, "pki.approve": &approve, "pki.request": &request} {
		if *dst, err = h.backend.HasPermission(r.Context(), session.User.ID, name); err != nil {
			return
		}
	}
	return
}

func (h *handler) pkiPage(r *http.Request, session domain.Session, title string) (page, error) {
	admin, read, approve, request, err := h.pkiPerms(r, session)
	return page{Title: title, User: &session.User, CSRF: session.CSRFToken, CanManagePKI: admin, CanApprovePKI: approve, CanRequestPKI: request, PKINote: map[bool]string{true: "all", false: ""}[read || admin],
		PKIKeyUsages: pki.KeyUsageNames(), PKIExtKeyUsages: pki.ExtKeyUsageNames(), PKIValueTypes: pki.ValueTypes, PKIReasons: reasonNames()}, err
}

func reasonNames() []string {
	names := make([]string, 0, len(pki.Reasons))
	for n := range pki.Reasons {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func (h *handler) pkiAdmin(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login?next=/admin/pki", http.StatusSeeOther)
		return
	}
	data, err := h.pkiPage(r, session, "PKI")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !data.CanManagePKI && data.PKINote == "" {
		h.rejectAdmin(w, r, session)
		return
	}
	h.pkiFill(r, &data)
	h.render(w, "pki.html", data)
}

func (h *handler) pkiFill(r *http.Request, data *page) {
	data.PKICAs, _ = h.backend.ListCAs(r.Context())
	data.PKIProfiles, _ = h.backend.ListProfiles(r.Context())
	data.PKIOIDs, _ = h.backend.ListOIDDefs(r.Context())
}

// pkiAction runs a PKI mutation that needs one permission.
func (h *handler) pkiAction(w http.ResponseWriter, r *http.Request, permission, template, redirect, msg string, run func(s domain.Session) error) {
	h.adminAction(w, r, permission, template, redirect, msg, func(s domain.Session) (page, error) {
		d, err := h.pkiPage(r, s, "PKI")
		h.pkiFill(r, &d)
		d.PKIRequests, _ = h.backend.ListCertRequests(r.Context(), "")
		return d, err
	}, run)
}

func atoi(v string) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0
	}
	return n
}

func (h *handler) pkiCreateCA(w http.ResponseWriter, r *http.Request) {
	h.pkiAction(w, r, "pki.admin", "pki.html", "/admin/pki", "CA created", func(s domain.Session) error {
		pathLen := -1
		if v := strings.TrimSpace(r.FormValue("path_len")); v != "" {
			pathLen = atoi(v)
		}
		_, err := h.backend.CreateCA(r.Context(), s.User.ID, store.CAParams{
			Name: r.FormValue("name"), ParentID: r.FormValue("parent_id"), Algo: r.FormValue("algo"), ValidityDays: atoi(r.FormValue("validity_days")), PathLen: pathLen,
			Subject: pki.Subject{CN: r.FormValue("cn"), O: r.FormValue("o"), OU: r.FormValue("ou"), C: r.FormValue("c")}, Backend: r.FormValue("backend"), KeyPath: r.FormValue("key_path"), ExternalURL: r.FormValue("external_url"), ExternalToken: r.FormValue("external_token"),
		}, r.RemoteAddr)
		return err
	})
}

func (h *handler) pkiCAStatus(w http.ResponseWriter, r *http.Request) {
	h.pkiAction(w, r, "pki.admin", "pki.html", "/admin/pki", "CA status updated", func(s domain.Session) error {
		return h.backend.SetCAStatus(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("status"), r.RemoteAddr)
	})
}

func (h *handler) pkiCreateOID(w http.ResponseWriter, r *http.Request) {
	h.pkiAction(w, r, "pki.admin", "pki.html", "/admin/pki", "OID definition created", func(s domain.Session) error {
		return h.backend.CreateOIDDef(r.Context(), s.User.ID, domain.PKIOIDDef{OID: r.FormValue("oid"), Name: r.FormValue("name"), Description: r.FormValue("description"), ValueType: r.FormValue("value_type"), DefaultValue: r.FormValue("default_value"), Critical: r.FormValue("critical") == "on"}, r.RemoteAddr)
	})
}

func (h *handler) pkiDeleteOID(w http.ResponseWriter, r *http.Request) {
	h.pkiAction(w, r, "pki.admin", "pki.html", "/admin/pki", "OID definition deleted", func(s domain.Session) error {
		return h.backend.DeleteOIDDef(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
	})
}

func (h *handler) pkiCreateProfile(w http.ResponseWriter, r *http.Request) {
	h.pkiAction(w, r, "pki.admin", "pki.html", "/admin/pki", "Profile created", func(s domain.Session) error {
		_ = r.ParseForm()
		p := domain.PKIProfile{Name: r.FormValue("name"), KeyUsage: r.Form["key_usage"], ExtKeyUsage: r.Form["ext_key_usage"], MaxValidityDays: atoi(r.FormValue("max_days")), DefaultDays: atoi(r.FormValue("default_days")),
			AllowedSANTypes: r.Form["san_types"], RequireSAN: r.FormValue("require_san") == "on", RequireCN: r.FormValue("require_cn") == "on", AllowedKeyAlgos: r.Form["key_algos"], MinRSABits: atoi(r.FormValue("min_rsa")), NameRules: strings.Split(r.FormValue("name_rules"), "\n"), CAIDs: r.Form["ca_ids"]}
		for _, v := range strings.Fields(r.FormValue("custom_eku")) {
			p.ExtKeyUsage = append(p.ExtKeyUsage, v)
		}
		for _, id := range r.Form["ext_defs"] {
			p.Extensions = append(p.Extensions, domain.PKIProfileExtension{OIDDefID: id, Value: r.FormValue("ext_value_" + id), Critical: r.FormValue("ext_critical_"+id) == "on"})
		}
		return h.backend.CreateProfile(r.Context(), s.User.ID, p, r.RemoteAddr)
	})
}

func (h *handler) pkiRequests(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login?next=/admin/pki/requests", http.StatusSeeOther)
		return
	}
	data, err := h.pkiPage(r, session, "Certificate requests")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !data.CanApprovePKI && !data.CanRequestPKI && !data.CanManagePKI {
		h.rejectAdmin(w, r, session)
		return
	}
	h.pkiFill(r, &data)
	owner := session.User.ID
	if data.CanApprovePKI {
		owner = ""
	}
	data.PKIRequests, err = h.backend.ListCertRequests(r.Context(), owner)
	if err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "pki_requests.html", data)
}

func (h *handler) pkiSubmit(w http.ResponseWriter, r *http.Request) {
	h.pkiAction(w, r, "pki.request", "pki_requests.html", "/admin/pki/requests", "Certificate requested", func(s domain.Session) error {
		_, err := h.backend.SubmitCertRequest(r.Context(), s.User.ID, r.FormValue("ca_id"), r.FormValue("profile_id"), r.FormValue("csr"), atoi(r.FormValue("days")), r.FormValue("renews_id"), r.RemoteAddr)
		return err
	})
}

func (h *handler) pkiApprove(w http.ResponseWriter, r *http.Request) {
	h.pkiAction(w, r, "pki.approve", "pki_requests.html", "/admin/pki/requests", "Certificate issued", func(s domain.Session) error {
		_, err := h.backend.ApproveCertRequest(r.Context(), s.User.ID, r.FormValue("id"), r.RemoteAddr)
		return err
	})
}

func (h *handler) pkiReject(w http.ResponseWriter, r *http.Request) {
	h.pkiAction(w, r, "pki.approve", "pki_requests.html", "/admin/pki/requests", "Request rejected", func(s domain.Session) error {
		return h.backend.RejectCertRequest(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("reason"), r.RemoteAddr)
	})
}

func (h *handler) pkiCertificates(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login?next=/admin/pki/certificates", http.StatusSeeOther)
		return
	}
	data, err := h.pkiPage(r, session, "Certificates")
	if err != nil {
		h.internalError(w, err)
		return
	}
	owner := session.User.ID
	if data.PKINote != "" || data.CanManagePKI || data.CanApprovePKI {
		owner = ""
	}
	if owner != "" && !data.CanRequestPKI {
		h.rejectAdmin(w, r, session)
		return
	}
	if data.PKICerts, err = h.backend.ListCertificates(r.Context(), owner); err != nil {
		h.internalError(w, err)
		return
	}
	h.render(w, "pki_certs.html", data)
}

// pkiDownload serves a certificate (and its chain) to its owner or to PKI readers.
func (h *handler) pkiDownload(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	id, isPEM := trimSuffix(r.PathValue("file"), ".pem")
	if !isPEM {
		http.NotFound(w, r)
		return
	}
	cert, err := h.backend.Certificate(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	owner, _ := h.backend.CertificateOwner(r.Context(), id)
	_, read, approve, _, perr := h.pkiPerms(r, session)
	admin, _ := h.backend.HasPermission(r.Context(), session.User.ID, "pki.admin")
	if perr != nil {
		h.internalError(w, perr)
		return
	}
	if owner != session.User.ID && !read && !approve && !admin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	chain, err := h.backend.CAChainPEM(r.Context(), cert.CAID)
	if err != nil {
		h.internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.pem"`, cert.Serial))
	_, _ = w.Write([]byte(cert.CertPEM + chain))
}

func (h *handler) pkiRevoke(w http.ResponseWriter, r *http.Request) {
	h.pkiAction(w, r, "pki.admin", "pki_certs.html", "/admin/pki/certificates", "Certificate revoked", func(s domain.Session) error {
		defer h.clearCRLCache()
		return h.backend.RevokeCertificate(r.Context(), s.User.ID, r.FormValue("id"), r.FormValue("reason"), r.RemoteAddr)
	})
}

func (h *handler) pkiInspectPage(w http.ResponseWriter, r *http.Request) {
	session, ok := currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login?next=/admin/pki/inspect", http.StatusSeeOther)
		return
	}
	data, err := h.pkiPage(r, session, "Inspect certificate chain")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !(data.CanManagePKI || data.CanApprovePKI || data.CanRequestPKI || data.PKINote != "") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	h.render(w, "pki_inspect.html", data)
}

// pkiInspect explains a pasted certificate or chain and checks it against the stored CAs.
func (h *handler) pkiInspect(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	session, ok := currentSession(r)
	if !ok || !validSessionCSRF(r, session) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data, err := h.pkiPage(r, session, "Inspect certificate chain")
	if err != nil {
		h.internalError(w, err)
		return
	}
	if !(data.CanManagePKI || data.CanApprovePKI || data.CanRequestPKI || data.PKINote != "") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	certs, perr := pki.ParseCertsPEM(r.FormValue("pem"))
	if perr != nil {
		data.Error = perr.Error()
		h.render(w, "pki_inspect.html", data)
		return
	}
	bundle, _ := h.backend.TrustBundlePEM(r.Context())
	roots := x509.NewCertPool()
	if known, kerr := pki.ParseCertsPEM(bundle); kerr == nil {
		for _, c := range known {
			roots.AddCert(c)
		}
	}
	inters := x509.NewCertPool()
	for _, c := range certs[1:] {
		inters.AddCert(c)
	}
	for i, c := range certs {
		info := describeCert(c)
		if i == 0 {
			if chains, verr := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); verr == nil {
				info.Trust = fmt.Sprintf("chains to a root in this NativeSSO trust bundle (%d certificates deep)", len(chains[0]))
			} else {
				info.Trust = "does not chain to this NativeSSO trust bundle: " + verr.Error()
			}
		}
		data.PKIInspect = append(data.PKIInspect, info)
	}
	h.render(w, "pki_inspect.html", data)
}

func describeCert(c *x509.Certificate) pkiCertInfo {
	info := pkiCertInfo{Subject: c.Subject.String(), Issuer: c.Issuer.String(), Serial: c.SerialNumber.Text(16), NotBefore: c.NotBefore.UTC().Format("2006-01-02 15:04"), NotAfter: c.NotAfter.UTC().Format("2006-01-02 15:04"), KeyAlgo: c.PublicKeyAlgorithm.String(), IsCA: c.IsCA}
	if c.Subject.String() == c.Issuer.String() {
		info.SelfSigned = "self-signed"
	}
	var usages []string
	for name, bit := range map[string]x509.KeyUsage{"digitalSignature": x509.KeyUsageDigitalSignature, "keyEncipherment": x509.KeyUsageKeyEncipherment, "certSign": x509.KeyUsageCertSign, "crlSign": x509.KeyUsageCRLSign, "keyAgreement": x509.KeyUsageKeyAgreement, "contentCommitment": x509.KeyUsageContentCommitment} {
		if c.KeyUsage&bit != 0 {
			usages = append(usages, name)
		}
	}
	sort.Strings(usages)
	for _, e := range c.ExtKeyUsage {
		usages = append(usages, fmt.Sprintf("eku:%d", e))
	}
	for _, o := range c.UnknownExtKeyUsage {
		usages = append(usages, "eku:"+o.String())
	}
	info.Usages = strings.Join(usages, ", ")
	info.SANs = strings.Join(append(append([]string{}, c.DNSNames...), c.EmailAddresses...), ", ")
	for _, ip := range c.IPAddresses {
		info.SANs += ", " + ip.String()
	}
	var exts []string
	for _, e := range c.Extensions {
		mark := ""
		if e.Critical {
			mark = " (critical)"
		}
		exts = append(exts, e.Id.String()+mark)
	}
	info.Extensions = strings.Join(exts, "; ")
	return info
}
