package httpserver

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ocsp"

	"nativesso/internal/domain"
	"nativesso/internal/pki"
	"nativesso/internal/store"
)

// asUser returns a view of the fixture with its own cookie jar signed in as username.
func (f *oidcFixture) asUser(username, password string) *oidcFixture {
	f.t.Helper()
	jar, _ := cookiejar.New(nil)
	other := *f
	other.http = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	_, page := other.page("/login")
	resp, _ := other.postForm("/login", url.Values{"csrf": {other.hidden(page, "csrf")}, "username": {username}, "password": {password}}, false)
	if resp.StatusCode != http.StatusSeeOther {
		f.t.Fatalf("login as %s: %d", username, resp.StatusCode)
	}
	return &other
}

func grant(t *testing.T, f *oidcFixture, username string, perms ...string) {
	t.Helper()
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateRole(ctx, admin.ID, username+"-role", "", perms, ""); err != nil {
		t.Fatal(err)
	}
	roles, _ := f.db.ListRoles(ctx)
	u, _ := f.db.UserByUsername(ctx, username)
	for _, r := range roles {
		if r.Name == username+"-role" {
			if err := f.db.AssignRole(ctx, admin.ID, r.ID, "user", u.ID, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func csrPEM(t *testing.T, cn string, dns ...string) string {
	t.Helper()
	key, _ := pki.GenerateKey(pki.AlgoP256)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestPKIWebWorkflowAndPublicEndpoints(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	key := make([]byte, 32)
	rand.Read(key)
	f.db.SetEncryptionKey(key)
	f.db.SetPublicBaseURL(f.issuer)
	admin, _ := f.db.UserByUsername(ctx, "admin")
	for _, name := range []string{"ann", "ben", "cy", "dee", "eve"} {
		f.db.CreateUser(ctx, admin.ID, name, name+"@example.com", name, name+" original password", "")
	}
	grant(t, f, "ann", "pki.request")
	grant(t, f, "ben", "pki.approve")
	grant(t, f, "dee", "pki.request")
	grant(t, f, "cy", "pki.request", "pki.approve") // may request and approve, but never the same request

	rootID, err := f.db.CreateCA(ctx, admin.ID, store.CAParams{Name: "Root", Subject: pki.Subject{CN: "Example Root"}, ValidityDays: 3650, PathLen: 1}, "")
	if err != nil {
		t.Fatal(err)
	}
	issuerID, err := f.db.CreateCA(ctx, admin.ID, store.CAParams{Name: "Issuing", ParentID: rootID, Subject: pki.Subject{CN: "Example Issuing"}, ValidityDays: 1825, PathLen: 0}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.CreateProfile(ctx, admin.ID, domain.PKIProfile{Name: "Web", KeyUsage: []string{"digitalSignature"}, ExtKeyUsage: []string{"serverAuth"}, MaxValidityDays: 90, DefaultDays: 30, AllowedSANTypes: []string{"dns"}, RequireSAN: true, AllowedKeyAlgos: []string{"ecdsa"}}, ""); err != nil {
		t.Fatal(err)
	}
	profiles, _ := f.db.ListProfiles(ctx)

	// public trust material needs no sign-in
	_, bundle := f.page("/pki/bundle.pem")
	if strings.Count(bundle, "BEGIN CERTIFICATE") != 1 {
		t.Errorf("bundle: %s", bundle)
	}
	resp, der := f.page("/pki/ca/" + issuerID + ".crt")
	if _, err = x509.ParseCertificate([]byte(der)); err != nil || resp.Header.Get("Content-Type") != "application/pkix-cert" {
		t.Errorf("CA certificate download: %v", err)
	}
	if resp, _ = f.page("/pki/ca/nope.crt"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown CA: %d", resp.StatusCode)
	}

	ann := f.asUser("ann", "ann original password")
	ben := f.asUser("ben", "ben original password")
	cy := f.asUser("cy", "cy original password")
	dee := f.asUser("dee", "dee original password")

	// ann may request but not approve, and cannot see the authorities page
	if resp, _ = ann.page("/admin/pki"); resp.StatusCode == http.StatusOK {
		t.Error("a requester could open the authority administration page")
	}
	_, page := ann.page("/admin/pki/requests")
	submit := func(u *oidcFixture, csr string) (*http.Response, string) {
		_, pg := u.page("/admin/pki/requests")
		return u.postForm("/admin/pki/requests", url.Values{"csrf": {u.hidden(pg, "csrf")}, "ca_id": {issuerID}, "profile_id": {profiles[0].ID}, "days": {"60"}, "csr": {csr}}, false)
	}
	if resp, body := submit(ann, "not a csr"); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "invalid CSR") {
		t.Errorf("bad CSR: %d", resp.StatusCode)
	}
	if resp, _ = submit(ann, csrPEM(t, "app.example.com", "app.example.com")); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("submit: %d", resp.StatusCode)
	}
	_, page = ann.page("/admin/pki/requests")
	if !strings.Contains(page, "pending") || strings.Contains(page, "Approve and issue") {
		t.Error("ann must see her request but no approve button")
	}
	reqs, _ := f.db.ListCertRequests(ctx, "")
	reqID := reqs[0].ID
	approve := func(u *oidcFixture, id string) (*http.Response, string) {
		_, pg := u.page("/admin/pki/requests")
		return u.postForm("/admin/pki/requests/approve", url.Values{"csrf": {u.hidden(pg, "csrf")}, "id": {id}}, false)
	}
	if resp, _ = approve(ann, reqID); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a requester approved: %d", resp.StatusCode)
	}

	// cy requests too, then cannot approve her own request but can approve ann's? (cy has approve)
	submit(cy, csrPEM(t, "cy.example.com", "cy.example.com"))
	reqs, _ = f.db.ListCertRequests(ctx, "")
	var cyReq string
	for _, r := range reqs {
		if r.RequesterName == "cy" {
			cyReq = r.ID
		}
	}
	if resp, body := approve(cy, cyReq); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "own request") {
		t.Errorf("self approval: %d", resp.StatusCode)
	}

	// ben sees every request and approves
	_, page = ben.page("/admin/pki/requests")
	if !strings.Contains(page, "app.example.com") || !strings.Contains(page, "cy.example.com") {
		t.Error("the approver does not see all requests")
	}
	if resp, _ = approve(ben, reqID); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("approval: %d", resp.StatusCode)
	}
	certs, _ := f.db.ListCertificates(ctx, "")
	certID := certs[0].ID

	// the owner and the approver can download the certificate with its chain; a stranger cannot
	resp, body := ann.page("/admin/pki/certificates/" + certID + ".pem")
	if resp.StatusCode != http.StatusOK || strings.Count(body, "BEGIN CERTIFICATE") != 3 {
		t.Fatalf("owner download: %d, %d certificates", resp.StatusCode, strings.Count(body, "BEGIN CERTIFICATE"))
	}
	if resp, _ = ben.page("/admin/pki/certificates/" + certID + ".pem"); resp.StatusCode != http.StatusOK {
		t.Errorf("approver download: %d", resp.StatusCode)
	}
	if resp, _ = dee.page("/admin/pki/certificates/" + certID + ".pem"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a stranger downloaded someone else's certificate: %d", resp.StatusCode)
	}
	if resp, _ = f.page("/admin/pki/certificates/" + certID + ".pem"); resp.StatusCode == http.StatusOK {
		t.Error("anonymous download")
	}
	_, listing := ann.page("/admin/pki/certificates")
	if !strings.Contains(listing, "app.example.com") || strings.Contains(listing, "cy.example.com") {
		t.Error("a requester must see only her own certificates")
	}

	// AZ-12: a signed-in user with no PKI permission cannot reach the inspector
	eve := f.asUser("eve", "eve original password")
	if resp, _ = eve.page("/admin/pki/inspect"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a user without a PKI permission reached the inspector: %d", resp.StatusCode)
	}

	// inspect: leaf + intermediate chain to the trust bundle
	leaf := strings.SplitN(body, "-----END CERTIFICATE-----", 3)
	leafPlusInter := leaf[0] + "-----END CERTIFICATE-----\n" + leaf[1] + "-----END CERTIFICATE-----\n"
	_, pg := ann.page("/admin/pki/inspect")
	_, insp := ann.postForm("/admin/pki/inspect", url.Values{"csrf": {ann.hidden(pg, "csrf")}, "pem": {leafPlusInter}}, false)
	if !strings.Contains(insp, "chains to a root in this NativeSSO trust bundle") || !strings.Contains(insp, "app.example.com") {
		t.Errorf("inspection: %s", insp)
	}
	_, insp = ann.postForm("/admin/pki/inspect", url.Values{"csrf": {ann.hidden(pg, "csrf")}, "pem": {csrPEM(t, "x")}}, false)
	if !strings.Contains(insp, "no certificates") {
		t.Error("a CSR was not rejected by the inspector")
	}

	// revocation: only pki.admin; then the CRL and OCSP agree
	if resp, _ = ben.postForm("/admin/pki/certificates/revoke", url.Values{"csrf": {ben.hidden(pageOf(ben, "/admin/pki/certificates"), "csrf")}, "id": {certID}, "reason": {"keyCompromise"}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("an approver revoked: %d", resp.StatusCode)
	}
	f.login()
	if resp, _ = f.postForm("/admin/pki/certificates/revoke", url.Values{"csrf": {f.hidden(pageOf(f, "/admin/pki/certificates"), "csrf")}, "id": {certID}, "reason": {"keyCompromise"}}, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	cert, _ := f.db.Certificate(ctx, certID)
	parsedLeaf, _ := pki.ParseCertPEM(cert.CertPEM)
	issuerPEM, _ := f.db.CACertPEM(ctx, issuerID)
	issuerCert, _ := pki.ParseCertPEM(issuerPEM)

	resp, crlBody := f.page("/pki/crl/" + issuerID + ".crl")
	crl, err := x509.ParseRevocationList([]byte(crlBody))
	if err != nil || resp.Header.Get("Content-Type") != "application/pkix-crl" || crl.CheckSignatureFrom(issuerCert) != nil || len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(parsedLeaf.SerialNumber) != 0 {
		t.Fatalf("CRL: %v", err)
	}

	ocspReq, _ := ocsp.CreateRequest(parsedLeaf, issuerCert, nil)
	post, _ := http.NewRequest("POST", f.issuer+"/pki/ocsp/"+issuerID, strings.NewReader(string(ocspReq)))
	post.Header.Set("Content-Type", "application/ocsp-request")
	r, err := http.DefaultClient.Do(post)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(r.Body)
	r.Body.Close()
	answer, err := ocsp.ParseResponse(raw, issuerCert)
	if err != nil || answer.Status != ocsp.Revoked || r.Header.Get("Content-Type") != "application/ocsp-response" {
		t.Fatalf("OCSP POST: %v", err)
	}
	_, viaGet := f.page("/pki/ocsp/" + issuerID + "/" + url.PathEscape(base64.StdEncoding.EncodeToString(ocspReq)))
	if a2, err := ocsp.ParseResponse([]byte(viaGet), issuerCert); err != nil || a2.Status != ocsp.Revoked {
		t.Errorf("OCSP GET: %v", err)
	}
	if r2, _ := http.Post(f.issuer+"/pki/ocsp/"+issuerID, "application/ocsp-request", strings.NewReader("")); r2.StatusCode != http.StatusBadRequest {
		t.Errorf("empty OCSP request: %d", r2.StatusCode)
	}
}

func pageOf(f *oidcFixture, path string) string { _, body := f.page(path); return body }

// C-3: the profile form takes name rules and CAs, and the list shows them.
func TestPKIProfileFormTakesNameRulesAndCAs(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	key := make([]byte, 32)
	rand.Read(key)
	f.db.SetEncryptionKey(key)
	f.db.SetPublicBaseURL(f.issuer)
	admin, _ := f.db.UserByUsername(ctx, "admin")
	caID, err := f.db.CreateCA(ctx, admin.ID, store.CAParams{Name: "Corp CA", Subject: pki.Subject{CN: "Corp CA"}, ValidityDays: 365, PathLen: 0}, "")
	if err != nil {
		t.Fatal(err)
	}
	f.login()
	form := func(rules string, cas ...string) url.Values {
		return url.Values{"name": {"Corp web"}, "default_days": {"30"}, "max_days": {"90"}, "key_usage": {"digitalSignature"}, "ext_key_usage": {"serverAuth"},
			"san_types": {"dns"}, "key_algos": {"ecdsa"}, "require_san": {"on"}, "name_rules": {rules}, "ca_ids": cas}
	}
	if resp, body := f.post("/admin/pki/profile", form("not a rule")); resp.StatusCode == http.StatusSeeOther {
		t.Fatalf("a malformed rule was saved: %s", body)
	}
	if resp, body := f.post("/admin/pki/profile", form("dns:corp.example.com\ncn:*", caID)); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	_, page := f.page("/admin/pki")
	if !strings.Contains(page, "dns:corp.example.com") || !strings.Contains(page, "1 CA(s) only") || !strings.Contains(page, `name="name_rules"`) || !strings.Contains(page, `name="ca_ids"`) {
		t.Error("the page does not show the rules and CA binding")
	}
}
