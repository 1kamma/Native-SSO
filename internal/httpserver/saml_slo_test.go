package httpserver

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"nativesso/internal/saml"
)

const spSLO = "https://sp.example.com/slo"

func deflateB64(xml string) string {
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.BestCompression)
	w.Write([]byte(xml))
	w.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// signedQuery builds a redirect-binding query signed with key.
func signedQuery(param, encoded, relay string, key *rsa.PrivateKey) string {
	parts := []string{param + "=" + url.QueryEscape(encoded)}
	if relay != "" {
		parts = append(parts, "RelayState="+url.QueryEscape(relay))
	}
	parts = append(parts, "SigAlg="+url.QueryEscape("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"))
	digest := sha256.Sum256([]byte(strings.Join(parts, "&")))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	return strings.Join(append(parts, "Signature="+url.QueryEscape(base64.StdEncoding.EncodeToString(sig))), "&")
}

func logoutRequestXML(id, issuer, nameID string) string {
	return `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + id + `" Version="2.0" IssueInstant="` + time.Now().UTC().Format(time.RFC3339) + `"><saml:Issuer>` + issuer + `</saml:Issuer><saml:NameID>` + nameID + `</saml:NameID></samlp:LogoutRequest>`
}

func authnXML(id string) string {
	return `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + id + `" Version="2.0" IssueInstant="` + time.Now().UTC().Format(time.RFC3339) + `"><saml:Issuer>` + spEntity + `</saml:Issuer></samlp:AuthnRequest>`
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSAMLSignedRequestsAndSingleLogout(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "Example SP", spACS, "email", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	sps, _ := f.db.ListSAMLServiceProviders(ctx)
	spID := sps[0].ID
	spKey, err := saml.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rsaKey := spKey.Key.(*rsa.PrivateKey)
	if err = f.db.SetSAMLServiceProviderSecurity(ctx, admin.ID, spID, "http://not-https.example.com/slo", "", ""); err == nil {
		t.Fatal("accepted an insecure SLO URL")
	}
	if err = f.db.SetSAMLServiceProviderSecurity(ctx, admin.ID, spID, spSLO, "not a certificate", ""); err == nil {
		t.Fatal("accepted garbage as a certificate")
	}
	if err = f.db.SetSAMLServiceProviderSecurity(ctx, admin.ID, spID, spSLO, certPEM(spKey.CertDER), ""); err != nil {
		t.Fatal(err)
	}
	f.login()

	get := func(query string) (*http.Response, string) { return f.page("/saml/sso?" + query) }

	// unsigned request from a provider that registered a certificate: refused
	if resp, _ := get("SAMLRequest=" + url.QueryEscape(deflateB64(authnXML("_a")))); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unsigned: %d", resp.StatusCode)
	}
	// correctly signed: accepted
	good := signedQuery("SAMLRequest", deflateB64(authnXML("_b")), "relay-1", rsaKey)
	if resp, body := get(good); resp.StatusCode != http.StatusOK || !strings.Contains(body, "SAMLResponse") {
		t.Fatalf("signed request: %d %s", resp.StatusCode, body)
	}
	// S-2: the same signed request cannot be used twice (a captured request would otherwise work forever)
	if resp, body := get(good); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "already used") {
		t.Errorf("replayed signed AuthnRequest: %d %s", resp.StatusCode, body)
	}
	// ... and a request whose IssueInstant is old is refused even though the signature is right
	stale := strings.Replace(authnXML("_stale"), time.Now().UTC().Format(time.RFC3339), time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), 1)
	if resp, body := get(signedQuery("SAMLRequest", deflateB64(stale), "r", rsaKey)); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not current") {
		t.Errorf("stale signed AuthnRequest: %d %s", resp.StatusCode, body)
	}
	// R-14: the same stale request is accepted on the return leg only from the browser that holds the signed marker for
	// exactly this request (a captured request presented elsewhere has no marker and must be fresh)
	staleQuery := signedQuery("SAMLRequest", deflateB64(stale), "r", rsaKey)
	withMarker := func(id string) (*http.Response, string) {
		req, _ := http.NewRequest("GET", f.issuer+"/saml/sso?"+staleQuery, nil)
		req.AddCookie(&http.Cookie{Name: samlStartCookie, Value: newSAMLStartToken(spEntity, id, time.Now().Add(-20*time.Minute))})
		return f.do(req)
	}
	if resp, body := withMarker("_other"); resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not current") {
		t.Errorf("a marker for another request was honoured: %d %s", resp.StatusCode, body)
	}
	if resp, body := withMarker("_stale"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "SAMLResponse") {
		t.Errorf("the return leg of a slow sign-in was refused: %d %s", resp.StatusCode, body)
	}
	// tampered RelayState, wrong key
	tampered := strings.Replace(good, "relay-1", "relay-2", 1)
	if resp, _ := get(tampered); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("tampered query: %d", resp.StatusCode)
	}
	other, _ := saml.NewIdentity()
	if resp, _ := get(signedQuery("SAMLRequest", deflateB64(authnXML("_c")), "", other.Key.(*rsa.PrivateKey))); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("wrong signing key: %d", resp.StatusCode)
	}
	// a signature over a different message cannot be replayed onto a new request
	parts := strings.Split(good, "&")
	forged := "SAMLRequest=" + url.QueryEscape(deflateB64(authnXML("_forged"))) + "&" + strings.Join(parts[1:], "&")
	if resp, _ := get(forged); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("replayed signature: %d", resp.StatusCode)
	}

	// S-1: a percent-encoded parameter name in front of the signed query used to pass verification
	// while the handler acted on the forged copy
	encoded := "SAML%52equest=" + url.QueryEscape(deflateB64(authnXML("_forged"))) + "&" + good
	if resp, _ := get(encoded); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("encoded parameter name: %d", resp.StatusCode)
	}

	// POST-binding style: enveloped XML signature
	doc := etree.NewDocument()
	_ = doc.ReadFromString(authnXML("_env"))
	sctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{spKey.CertDER}, PrivateKey: spKey.Key}))
	sctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := sctx.SignEnveloped(doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	doc2 := etree.NewDocument()
	doc2.SetRoot(signed)
	xmlBytes, _ := doc2.WriteToBytes()
	if resp, _ := get("SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(xmlBytes))); resp.StatusCode != http.StatusOK {
		t.Errorf("enveloped signature: %d", resp.StatusCode)
	}

	// signed request survives the sign-in redirect (signature params are preserved)
	anon := newOIDCFixture(t)
	aAdmin, _ := anon.db.UserByUsername(ctx, "admin")
	_ = anon.db.CreateSAMLServiceProvider(ctx, aAdmin.ID, spEntity, "Example SP", spACS, "email", "")
	anon.publishTestApp("saml")
	aSPs, _ := anon.db.ListSAMLServiceProviders(ctx)
	_ = anon.db.SetSAMLServiceProviderSecurity(ctx, aAdmin.ID, aSPs[0].ID, spSLO, certPEM(spKey.CertDER), "")
	signedQ := signedQuery("SAMLRequest", deflateB64(authnXML("_d")), "r", rsaKey)
	resp, _ := anon.page("/saml/sso?" + signedQ)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Path != "/login" {
		t.Fatalf("anonymous: %v", loc)
	}
	anon.login()
	if resp, body := anon.page(loc.Query().Get("next")); resp.StatusCode != http.StatusOK || !strings.Contains(body, "SAMLResponse") {
		t.Errorf("signed request after sign-in: %d", resp.StatusCode)
	}

	// single logout: signed LogoutRequest ends the session and answers with a signed LogoutResponse
	logout := func(xml, relay string, key *rsa.PrivateKey) (*http.Response, string) {
		return f.page("/saml/slo?" + signedQuery("SAMLRequest", deflateB64(xml), relay, key))
	}
	if resp, _ := f.page("/saml/slo?SAMLRequest=" + url.QueryEscape(deflateB64(logoutRequestXML("_x", spEntity, "admin@example.com")))); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unsigned logout: %d", resp.StatusCode)
	}
	// FE-16: an over-long RelayState is refused on single logout, as on sign-in
	if resp, _ := logout(logoutRequestXML("_long", spEntity, "admin@example.com"), strings.Repeat("r", 600), rsaKey); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("long RelayState: %d", resp.StatusCode)
	}
	// FE-1: a signed SAMLResponse must not vouch for an unsigned SAMLRequest in the same query
	signedResp := signedQuery("SAMLResponse", deflateB64("<x/>"), "", rsaKey)
	fe1Forged := "SAMLRequest=" + url.QueryEscape(deflateB64(logoutRequestXML("_forged", spEntity, "admin@example.com"))) + "&" + signedResp
	if resp, _ := f.page("/saml/slo?" + fe1Forged); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("fe1Forged request under a signed response: %d", resp.StatusCode)
	}
	resp, _ = logout(logoutRequestXML("_y", spEntity, "someone-else@example.com"), "", rsaKey)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("mismatched logout: %d", resp.StatusCode)
	}
	if r, _ := f.page("/account/security"); r.StatusCode != http.StatusOK {
		t.Fatal("a logout request for another user ended this session")
	}
	if !strings.Contains(decodeLogoutStatus(t, resp.Header.Get("Location")), "Requester") {
		t.Error("mismatched logout must not report Success")
	}

	resp, _ = logout(logoutRequestXML("_z", spEntity, "admin@example.com"), "bye", rsaKey)
	target := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(target, spSLO+"?") {
		t.Fatalf("logout: %d %q", resp.StatusCode, target)
	}
	if r, _ := f.page("/account/security"); r.StatusCode == http.StatusOK {
		t.Error("the session survived single logout")
	}
	// S-2: the same signed LogoutRequest is refused the second time
	if resp, _ := logout(logoutRequestXML("_z", spEntity, "admin@example.com"), "bye", rsaKey); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("replayed LogoutRequest: %d", resp.StatusCode)
	}
	status := decodeLogoutStatus(t, target)
	if !strings.Contains(status, "Success") || !strings.Contains(status, `InResponseTo="_z"`) {
		t.Errorf("response: %s", status)
	}
	// the response is signed by the IdP certificate from the metadata
	u, _ := url.Parse(target)
	if err := saml.VerifyRedirectSignature(u.RawQuery, f.samlIDPCert()); err != nil {
		t.Errorf("LogoutResponse signature: %v", err)
	}
	if !strings.Contains(u.RawQuery, "RelayState=bye") {
		t.Error("RelayState not echoed")
	}
	if _, body := f.page("/saml/metadata"); !strings.Contains(body, "SingleLogoutService") {
		t.Error("metadata does not advertise single logout")
	}
}

func decodeLogoutStatus(t *testing.T, target string) string {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLResponse"))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	return string(data)
}

func metadataCerts(t *testing.T, f *oidcFixture) []*x509.Certificate {
	t.Helper()
	_, body := f.page("/saml/metadata")
	var md struct {
		Certs []string `xml:"IDPSSODescriptor>KeyDescriptor>KeyInfo>X509Data>X509Certificate"`
	}
	if err := xml.Unmarshal([]byte(body), &md); err != nil {
		t.Fatal(err)
	}
	var out []*x509.Certificate
	for _, c := range md.Certs {
		der, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(c))
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cert)
	}
	return out
}

func assertionSignedBy(t *testing.T, f *oidcFixture, cert *x509.Certificate) bool {
	t.Helper()
	_, body := f.page("/saml/sso?SAMLRequest=" + url.QueryEscape(authnRequest("_rot", spEntity, spACS, true)))
	raw, err := base64.StdEncoding.DecodeString(html.UnescapeString(f.hidden(body, "SAMLResponse")))
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err = doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	validator := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	_, verr := validator.Validate(doc.Root().FindElement("./Assertion"))
	return verr == nil
}

func TestSAMLSigningKeyRotation(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "SP", spACS, "email", ""); err != nil {
		t.Fatal(err)
	}
	f.publishTestApp("saml")
	f.login()
	original := metadataCerts(t, f)
	if len(original) != 1 {
		t.Fatalf("initial metadata: %d certificates", len(original))
	}
	if err := f.db.ActivateSAMLKey(ctx, admin.ID, ""); err == nil {
		t.Fatal("activated without a staged key")
	}

	// stage through the admin interface (CSRF protected)
	_, pg := f.page("/admin/saml")
	if resp, _ := f.postForm("/admin/saml/key/stage", url.Values{"csrf": {"forged"}}, false); resp.StatusCode != http.StatusForbidden {
		t.Errorf("stage without CSRF: %d", resp.StatusCode)
	}
	if resp, _ := f.postForm("/admin/saml/key/stage", url.Values{"csrf": {f.hidden(pg, "csrf")}}, false); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("stage: %d", resp.StatusCode)
	}
	staged := metadataCerts(t, f)
	if len(staged) != 2 || !staged[0].Equal(original[0]) {
		t.Fatalf("staging must publish the new certificate next to the current one: %d", len(staged))
	}
	if !assertionSignedBy(t, f, original[0]) || assertionSignedBy(t, f, staged[1]) {
		t.Fatal("staging must not change the signing key")
	}

	if err := f.db.ActivateSAMLKey(ctx, admin.ID, ""); err != nil {
		t.Fatal(err)
	}
	after := metadataCerts(t, f)
	if len(after) != 2 || !after[0].Equal(staged[1]) || !after[1].Equal(original[0]) {
		t.Fatalf("after activation the new certificate leads and the old one stays published (%d)", len(after))
	}
	if !assertionSignedBy(t, f, staged[1]) || assertionSignedBy(t, f, original[0]) {
		t.Fatal("assertions must now be signed with the new key only")
	}
	if err := f.db.ActivateSAMLKey(ctx, admin.ID, ""); err == nil {
		t.Error("a staged key was activated twice")
	}
}

// R-6: a slow sign-in does not make the return leg of a signed request fail, but a stale request is still refused at first sight.
func TestSignedAuthnRequestSurvivesASlowSignIn(t *testing.T) {
	now := time.Now()
	if err := checkSignedSAMLRequest(now.Add(-time.Hour), "", "x", now, true); err == nil {
		t.Fatal("a stale request was accepted at first presentation")
	}
	if err := checkSignedSAMLRequest(now.Add(-6*time.Minute), "", "x", now, false); err != nil {
		t.Fatalf("the return leg was refused: %v", err)
	}
	if err := checkSignedSAMLRequest(now, "https://other/saml/sso", "https://idp/saml/sso", now, false); err == nil {
		t.Fatal("a wrong Destination was accepted on the return leg")
	}
	token := newSAMLStartToken("sp", "_1", now)
	if !validSAMLStartToken(token, "sp", "_1", now.Add(20*time.Minute), samlLoginWindow) {
		t.Error("the marker was refused within the sign-in window")
	}
	if validSAMLStartToken(token, "sp", "_1", now.Add(40*time.Minute), samlLoginWindow) {
		t.Error("the sign-in window never ends")
	}
	if validSAMLStartToken(token, "sp", "_2", now, samlLoginWindow) || validSAMLStartToken(token, "other", "_1", now, samlLoginWindow) {
		t.Error("a marker issued for one request works for another")
	}
	if validSAMLStartToken("1.AAAA", "sp", "_1", now, samlLoginWindow) || validSAMLStartToken("", "sp", "_1", now, samlLoginWindow) {
		t.Error("a forged marker was accepted")
	}
}
