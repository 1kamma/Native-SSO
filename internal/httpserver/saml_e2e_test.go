package httpserver

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"html"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

const spEntity = "https://sp.example.com/metadata"
const spACS = "https://sp.example.com/acs"

func authnRequest(id, issuer, acs string, deflate bool) string {
	xmlDoc := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + id + `" Version="2.0" IssueInstant="` + time.Now().UTC().Format(time.RFC3339) + `"`
	if acs != "" {
		xmlDoc += ` AssertionConsumerServiceURL="` + acs + `"`
	}
	xmlDoc += `><saml:Issuer>` + issuer + `</saml:Issuer></samlp:AuthnRequest>`
	data := []byte(xmlDoc)
	if deflate {
		var buf bytes.Buffer
		w, _ := flate.NewWriter(&buf, flate.BestCompression)
		w.Write(data)
		w.Close()
		data = buf.Bytes()
	}
	return base64.StdEncoding.EncodeToString(data)
}

func (f *oidcFixture) samlIDPCert() *x509.Certificate {
	f.t.Helper()
	_, body := f.page("/saml/metadata")
	var md struct {
		Cert string `xml:"IDPSSODescriptor>KeyDescriptor>KeyInfo>X509Data>X509Certificate"`
	}
	if err := xml.Unmarshal([]byte(body), &md); err != nil {
		f.t.Fatalf("metadata: %v\n%s", err, body)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(md.Cert))
	if err != nil {
		f.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		f.t.Fatal(err)
	}
	return cert
}

func TestSAMLSingleSignOnEndToEnd(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Example SP", spACS, "email", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	if err := f.db.CreateGroup(ctx, admin.ID, "staff", "", ""); err != nil {
		t.Fatal(err)
	}
	groups, _ := f.db.ListGroups(ctx)
	if err := f.db.AddGroupMember(ctx, admin.ID, groups[0].ID, admin.ID, ""); err != nil {
		t.Fatal(err)
	}

	sso := func(req, relay string) (*http.Response, string) {
		return f.page("/saml/sso?" + url.Values{"SAMLRequest": {req}, "RelayState": {relay}}.Encode())
	}
	request := authnRequest("_req123", spEntity, spACS, true)

	// signed out: send the user to sign in, returning to the same request
	resp, _ := sso(request, "state-1")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || loc.Path != "/login" || !strings.Contains(loc.Query().Get("next"), "/saml/sso") {
		t.Fatalf("anonymous: %d %v", resp.StatusCode, loc)
	}

	f.login()
	resp, body := sso(request, "state-1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sso status %d: %s", resp.StatusCode, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action https://sp.example.com") {
		t.Errorf("CSP must allow posting to the SP only: %q", csp)
	}
	if !strings.Contains(body, `action="`+spACS+`"`) || f.hidden(body, "RelayState") != "state-1" {
		t.Fatalf("post form wrong:\n%s", body)
	}
	raw, err := base64.StdEncoding.DecodeString(html.UnescapeString(f.hidden(body, "SAMLResponse")))
	if err != nil {
		t.Fatal(err)
	}

	doc := etree.NewDocument()
	if err = doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	response := doc.Root()
	if response.SelectAttrValue("InResponseTo", "") != "_req123" || response.SelectAttrValue("Destination", "") != spACS {
		t.Errorf("response attrs: %s", raw)
	}
	assertion := response.FindElement("./Assertion")
	if assertion == nil {
		t.Fatalf("no assertion: %s", raw)
	}

	// signature verifies against the certificate published in the metadata
	validator := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{f.samlIDPCert()}})
	if _, err = validator.Validate(assertion); err != nil {
		t.Fatalf("signature invalid: %v\n%s", err, raw)
	}
	for _, want := range []string{"admin@example.com", spEntity, "_req123", "Administrator"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("assertion lacks %q", want)
		}
	}
	// FE-8: group names are not part of the default attribute set
	if strings.Contains(string(raw), "staff") {
		t.Error("default attributes released group names")
	}
	if assertion.FindElement("./Subject/NameID").Text() != "admin@example.com" {
		t.Error("NameID should be the email address")
	}
	if assertion.ChildElements()[1].Tag != "Signature" {
		t.Error("Signature must follow the Issuer")
	}

	// tampering breaks the signature
	tampered := strings.Replace(string(raw), "admin@example.com", "root@example.com", 1)
	tdoc := etree.NewDocument()
	_ = tdoc.ReadFromBytes([]byte(tampered))
	if _, err = validator.Validate(tdoc.Root().FindElement("./Assertion")); err == nil {
		t.Error("a modified assertion still validated")
	}

	// independent check with xmlsec1 when installed
	if path, lookErr := exec.LookPath("xmlsec1"); lookErr == nil {
		dir := t.TempDir()
		file, certFile := filepath.Join(dir, "r.xml"), filepath.Join(dir, "idp.pem")
		_ = os.WriteFile(file, raw, 0o600)
		pemBytes := "-----BEGIN CERTIFICATE-----\n" + base64.StdEncoding.EncodeToString(f.samlIDPCert().Raw) + "\n-----END CERTIFICATE-----\n"
		_ = os.WriteFile(certFile, []byte(pemBytes), 0o600)
		out, runErr := exec.Command(path, "--verify", "--trusted-pem", certFile, "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:assertion:Assertion", file).CombinedOutput()
		if runErr != nil || !strings.Contains(string(out), "OK") {
			t.Errorf("xmlsec1 rejected the signature: %v\n%s", runErr, out)
		}
	} else {
		t.Log("xmlsec1 not installed; skipped independent verification")
	}
}

func TestSAMLRejectsUnregisteredRequests(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Example SP", spACS, "persistent", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	f.login()
	get := func(req string) int {
		resp, _ := f.page("/saml/sso?" + url.Values{"SAMLRequest": {req}}.Encode())
		return resp.StatusCode
	}
	if code := get(authnRequest("_1", "https://evil.example/metadata", spACS, true)); code != http.StatusBadRequest {
		t.Errorf("unknown issuer: %d", code)
	}
	if code := get(authnRequest("_1", spEntity, "https://evil.example/acs", true)); code != http.StatusBadRequest {
		t.Errorf("foreign ACS: %d", code)
	}
	if code := get("!!!notbase64"); code != http.StatusBadRequest {
		t.Errorf("garbage: %d", code)
	}
	if code := get(base64.StdEncoding.EncodeToString([]byte("<Foo/>"))); code != http.StatusBadRequest {
		t.Errorf("wrong root element: %d", code)
	}
	// uncompressed (HTTP-POST binding) requests work, and a disabled SP is refused
	if code := get(authnRequest("_2", spEntity, spACS, false)); code != http.StatusOK {
		t.Errorf("POST-binding request: %d", code)
	}
	sps, _ := f.db.ListSAMLServiceProviders(ctx)
	if err := f.db.SetSAMLServiceProviderActive(ctx, admin.ID, sps[0].ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if code := get(authnRequest("_3", spEntity, spACS, true)); code != http.StatusBadRequest {
		t.Errorf("disabled SP: %d", code)
	}
}

func TestSAMLDisabledByDefault(t *testing.T) {
	f := newOIDCFixture(t)
	handler := New(configWithoutSAML(f.issuer), fakeBackend{})
	for _, path := range []string{"/saml/metadata", "/saml/sso?SAMLRequest=x"} {
		rec := newRecorder()
		handler.ServeHTTP(rec, newGet(path))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
}

// FE-5: with "release only verified email" a user whose address is not verified gets neither the email attribute
// nor the email NameID, and one whose address is verified gets both.
func TestSAMLVerifiedEmailOnly(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Example SP", spACS, "email", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	if err := f.db.CreateUser(ctx, admin.ID, "ann", "ann@example.com", "Ann", "ann long password", ""); err != nil {
		t.Fatal(err)
	}
	ann, _ := f.db.UserByUsername(ctx, "ann")
	sps, _ := f.db.ListSAMLServiceProviders(ctx)
	if err := f.db.SetSAMLServiceProviderVerifiedEmailOnly(ctx, admin.ID, sps[0].ID, true, ""); err != nil {
		t.Fatal(err)
	}
	as := f.asUser("ann", "ann long password")
	assertion := func(id string) string {
		t.Helper()
		resp, body := as.page("/saml/sso?" + url.Values{"SAMLRequest": {authnRequest(id, spEntity, spACS, true)}}.Encode())
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("sso status %d: %s", resp.StatusCode, body)
		}
		raw, err := base64.StdEncoding.DecodeString(html.UnescapeString(as.hidden(body, "SAMLResponse")))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if raw := assertion("_unverified"); strings.Contains(raw, "ann@example.com") {
		t.Error("an unverified address was released")
	} else if !strings.Contains(raw, ann.ID) {
		t.Error("the NameID did not fall back to the persistent user ID")
	}
	if err := f.db.SetUserEmailVerified(ctx, admin.ID, ann.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	if raw := assertion("_verified"); !strings.Contains(raw, "ann@example.com") {
		t.Error("a verified address was withheld")
	}
}
