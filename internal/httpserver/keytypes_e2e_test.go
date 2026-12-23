package httpserver

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"html"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"

	"nativesso/internal/keys"
	protocol "nativesso/internal/oidc"
	"nativesso/internal/saml"
)

func pairFor(t *testing.T, kind string) (certPEM, keyPEM string, key crypto.Signer) {
	t.Helper()
	key, err := keys.Generate(kind)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "e2e " + kind}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err = keys.MarshalPrivate(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), keyPEM, key
}

// jwsVerified checks an ID token with only the standard library and the published JWK.
func jwsVerified(t *testing.T, token string, jwk map[string]any) bool {
	t.Helper()
	b := func(s string) []byte {
		v, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	parts := strings.Split(token, ".")
	msg, sig := []byte(parts[0]+"."+parts[1]), b(parts[2])
	switch jwk["kty"] {
	case "EC":
		curves := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}
		pub := &ecdsa.PublicKey{Curve: curves[jwk["crv"].(string)], X: new(big.Int).SetBytes(b(jwk["x"].(string))), Y: new(big.Int).SetBytes(b(jwk["y"].(string)))}
		var sum []byte
		switch jwk["alg"] {
		case "ES256":
			d := sha256.Sum256(msg)
			sum = d[:]
		case "ES384":
			d := sha512.Sum384(msg)
			sum = d[:]
		case "ES512":
			d := sha512.Sum512(msg)
			sum = d[:]
		default:
			t.Fatalf("alg %v", jwk["alg"])
		}
		return ecdsa.Verify(pub, sum, new(big.Int).SetBytes(sig[:len(sig)/2]), new(big.Int).SetBytes(sig[len(sig)/2:]))
	case "OKP":
		return ed25519.Verify(ed25519.PublicKey(b(jwk["x"].(string))), msg, sig)
	}
	t.Fatalf("kty %v", jwk["kty"])
	return false
}

func TestOIDCFlowWithEveryKeyType(t *testing.T) {
	for _, kind := range []string{"p256", "p384", "p521", "ed25519"} {
		t.Run(kind, func(t *testing.T) {
			f := newOIDCFixture(t)
			_, keyPEM, key := pairFor(t, kind)
			if _, err := f.db.ImportSigningKey(context.Background(), "", keyPEM, ""); err != nil {
				t.Fatal(err)
			}
			want, _ := keys.For(key.Public())

			resp, err := http.Get(f.issuer + "/.well-known/openid-configuration")
			if err != nil {
				t.Fatal(err)
			}
			var disc struct {
				Algs []string `json:"id_token_signing_alg_values_supported"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&disc)
			resp.Body.Close()
			if len(disc.Algs) == 0 || disc.Algs[0] != want.JWS {
				t.Errorf("discovery lists %v, want %s first", disc.Algs, want.JWS)
			}

			f.login()
			code := f.authorize("openid profile email")
			resp2, tokens := f.exchange(code)
			if resp2.StatusCode != http.StatusOK {
				t.Fatalf("token status %d: %v", resp2.StatusCode, tokens)
			}
			idToken := tokens["id_token"].(string)

			jr, err := http.Get(f.issuer + "/oauth2/jwks")
			if err != nil {
				t.Fatal(err)
			}
			var set struct{ Keys []map[string]any }
			_ = json.NewDecoder(jr.Body).Decode(&set)
			jr.Body.Close()
			if len(set.Keys) == 0 || set.Keys[0]["alg"] != want.JWS {
				t.Fatalf("jwks %v", set.Keys)
			}
			header, _ := base64.RawURLEncoding.DecodeString(strings.Split(idToken, ".")[0])
			var h map[string]string
			_ = json.Unmarshal(header, &h)
			if h["alg"] != want.JWS || h["kid"] != set.Keys[0]["kid"] {
				t.Errorf("token header %v vs key %v", h, set.Keys[0])
			}
			if !jwsVerified(t, idToken, set.Keys[0]) {
				t.Fatal("the published key does not verify the ID token")
			}
			payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(idToken, ".")[1])
			var claims map[string]any
			_ = json.Unmarshal(payload, &claims)
			if claims["at_hash"] != protocolAtHashFor(tokens["access_token"].(string), want) {
				t.Errorf("at_hash %v", claims["at_hash"])
			}
		})
	}
}

func TestSAMLWithEveryKeyType(t *testing.T) {
	for _, kind := range []string{"rsa", "p256", "p384", "p521", "ed25519"} {
		t.Run(kind, func(t *testing.T) {
			f := newOIDCFixture(t)
			ctx := context.Background()
			admin, _ := f.db.UserByUsername(ctx, "admin")
			certPEM, keyPEM, spKey := pairFor(t, kind)
			if err := f.db.CreateSAMLServiceProvider(ctx, admin.ID, spEntity, "SP", spACS, "email", ""); err != nil {
				t.Fatal(err)
			}
			f.publishTestApp("saml")
			sps, _ := f.db.ListSAMLServiceProviders(ctx)
			// the provider signs its requests with this key type; the IdP checks them against the registered certificate
			if err := f.db.SetSAMLServiceProviderSecurity(ctx, admin.ID, sps[0].ID, spSLO, certPEM, ""); err != nil {
				t.Fatal(err)
			}
			// and the IdP itself signs with a custom key of the same type
			if err := f.db.StageSAMLCustomKey(ctx, admin.ID, certPEM, keyPEM, ""); err != nil {
				t.Fatal(err)
			}
			if err := f.db.ActivateSAMLKey(ctx, admin.ID, ""); err != nil {
				t.Fatal(err)
			}
			f.login()

			alg, _ := keys.For(spKey.Public())
			query := func(id, relay string) string {
				parts := []string{"SAMLRequest=" + url.QueryEscape(deflateB64(authnXML(id)))}
				if relay != "" {
					parts = append(parts, "RelayState="+url.QueryEscape(relay))
				}
				parts = append(parts, "SigAlg="+url.QueryEscape(alg.XML))
				sig, err := keys.Sign(spKey, alg, []byte(strings.Join(parts, "&")))
				if err != nil {
					t.Fatal(err)
				}
				return strings.Join(append(parts, "Signature="+url.QueryEscape(base64.StdEncoding.EncodeToString(sig))), "&")
			}
			good := query("_k1", "relay")
			resp, body := f.page("/saml/sso?" + good)
			if resp.StatusCode != http.StatusOK || !strings.Contains(body, "SAMLResponse") {
				t.Fatalf("signed request refused: %d %s", resp.StatusCode, body)
			}
			if resp, _ = f.page("/saml/sso?" + strings.Replace(good, "relay", "other", 1)); resp.StatusCode != http.StatusBadRequest {
				t.Errorf("tampered request: %d", resp.StatusCode)
			}

			// the IdP's response verifies against the certificate published for the key
			raw, err := base64.StdEncoding.DecodeString(html.UnescapeString(f.hidden(body, "SAMLResponse")))
			if err != nil {
				t.Fatalf("response: %v", err)
			}
			doc := etree.NewDocument()
			if err = doc.ReadFromBytes(raw); err != nil {
				t.Fatal(err)
			}
			cert, _ := saml.ParseCertificate(certPEM)
			if _, err = saml.ValidateSigned(doc.Root().FindElement("./Assertion"), cert); err != nil {
				t.Fatalf("assertion signed with %s does not verify: %v", kind, err)
			}
			meta, _ := f.page("/saml/metadata")
			if meta.StatusCode != http.StatusOK {
				t.Errorf("metadata: %d", meta.StatusCode)
			}
		})
	}
}

func protocolAtHashFor(token string, alg keys.Algorithm) string {
	return protocol.AccessTokenHash(token, alg)
}

// TestKeyGenerationForms drives the admin forms that generate a key of the chosen type.
func TestKeyGenerationForms(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	_, page := f.page("/admin/saml")
	for _, option := range []string{`value="rsa"`, `value="p256"`, `value="p384"`, `value="p521"`, `value="ed25519"`} {
		if strings.Count(page, option) < 2 {
			t.Errorf("both key type selectors need %s", option)
		}
	}
	csrf := f.hidden(page, "csrf")
	post := func(path, kind string) *http.Response {
		resp, _ := f.postForm(path, url.Values{"csrf": {csrf}, "key_type": {kind}}, false)
		return resp
	}
	for _, kind := range []string{"p256", "p384", "p521", "ed25519"} {
		want, _ := keys.For(mustGenerate(t, kind).Public())
		if resp := post("/admin/oidc/key/generate", kind); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("generate %s: %d", kind, resp.StatusCode)
		}
		jr, err := http.Get(f.issuer + "/oauth2/jwks")
		if err != nil {
			t.Fatal(err)
		}
		var set struct{ Keys []map[string]any }
		_ = json.NewDecoder(jr.Body).Decode(&set)
		jr.Body.Close()
		if set.Keys[0]["alg"] != want.JWS {
			t.Errorf("after generating %s the JWKS leads with %v", kind, set.Keys[0]["alg"])
		}

		if resp := post("/admin/saml/key/stage", kind); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("stage %s: %d", kind, resp.StatusCode)
		}
		if resp := post("/admin/saml/key/activate", ""); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("activate %s: %d", kind, resp.StatusCode)
		}
		id, err := f.db.SAMLIdentity(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := keys.For(id.Key.Public()); got != want {
			t.Errorf("SAML key after staging %s is %s", kind, got.JWS)
		}
	}
	if resp := post("/admin/saml/key/stage", "dsa"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown key type: %d", resp.StatusCode)
	}
	if resp := post("/admin/oidc/key/generate", "dsa"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown OIDC key type: %d", resp.StatusCode)
	}
	// no choice made keeps RSA
	if resp := post("/admin/oidc/key/generate", ""); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("default: %d", resp.StatusCode)
	}
}

func mustGenerate(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	k, err := keys.Generate(kind)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestAPIDocsAreLinkedFromTheAdminUI makes sure the REST API and Swagger can be found without knowing the URL.
func TestAPIDocsAreLinkedFromTheAdminUI(t *testing.T) {
	f := newOIDCFixture(t)
	f.login()
	for _, page := range []string{"/admin", "/admin/audit", "/admin/service-accounts", "/admin/saml"} {
		resp, body := f.page(page)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `href="/api/docs"`) {
			t.Errorf("%s does not link to the API docs (%d)", page, resp.StatusCode)
		}
	}
	if _, body := f.page("/admin/service-accounts"); !strings.Contains(body, `/api/v1/openapi.json`) {
		t.Error("the service accounts page should point at the OpenAPI document")
	}
	if resp, body := f.page("/api/docs"); resp.StatusCode != http.StatusOK || !strings.Contains(body, "swagger-ui") {
		t.Errorf("docs page: %d", resp.StatusCode)
	}
}
