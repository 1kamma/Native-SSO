package socialoidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type provider struct {
	server *httptest.Server
	rsaKey *rsa.PrivateKey
	ecKey  *ecdsa.PrivateKey
	md     Metadata
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	p := &provider{}
	p.rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	p.ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mux := http.NewServeMux()
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": p.server.URL, "authorization_endpoint": p.server.URL + "/authorize", "token_endpoint": p.server.URL + "/token", "jwks_uri": p.server.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "RSA", "kid": "r1", "n": raw.EncodeToString(p.rsaKey.N.Bytes()), "e": raw.EncodeToString(big.NewInt(int64(p.rsaKey.E)).Bytes())},
			{"kty": "EC", "kid": "e1", "crv": "P-256", "x": raw.EncodeToString(p.ecKey.X.Bytes()), "y": raw.EncodeToString(p.ecKey.Y.Bytes())},
		}})
	})
	md, err := Discover(context.Background(), p.server.URL)
	if err != nil { t.Fatal(err) }
	p.md = md
	return p
}

func (p *provider) token(t *testing.T, alg, kid string, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid})
	c, _ := json.Marshal(claims)
	signing := raw.EncodeToString(h) + "." + raw.EncodeToString(c)
	sum := sha256.Sum256([]byte(signing))
	var sig []byte
	switch alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, p.rsaKey, crypto.SHA256, sum[:])
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, p.ecKey, sum[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "none":
		return signing + "."
	}
	return signing + "." + raw.EncodeToString(sig)
}

func (p *provider) claims(over map[string]any) map[string]any {
	c := map[string]any{"iss": p.server.URL, "sub": "user-1", "aud": "client-1", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": "n1", "email": "a@example.com", "email_verified": true, "name": "Alice"}
	for k, v := range over { if v == nil { delete(c, k) } else { c[k] = v } }
	return c
}

func TestVerifyIDToken(t *testing.T) {
	p := newProvider(t)
	ctx, now := context.Background(), time.Now()
	for _, alg := range []string{"RS256", "ES256"} {
		kid := map[string]string{"RS256": "r1", "ES256": "e1"}[alg]
		c, err := VerifyIDToken(ctx, p.md, p.token(t, alg, kid, p.claims(nil)), "client-1", "n1", now)
		if err != nil || c.Subject != "user-1" || c.Email != "a@example.com" || !c.EmailVerified || c.Name != "Alice" { t.Errorf("%s: %#v %v", alg, c, err) }
	}
	bad := map[string]struct {
		token string
		want  string
	}{
		"wrong audience":  {p.token(t, "RS256", "r1", p.claims(map[string]any{"aud": "other"})), "audience"},
		"wrong issuer":    {p.token(t, "RS256", "r1", p.claims(map[string]any{"iss": "https://evil.example"})), "issuer"},
		"expired":         {p.token(t, "RS256", "r1", p.claims(map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})), "expired"},
		"no expiry":       {p.token(t, "RS256", "r1", p.claims(map[string]any{"exp": nil})), "expired"},
		"wrong nonce":     {p.token(t, "RS256", "r1", p.claims(map[string]any{"nonce": "replayed"})), "nonce"},
		"no nonce":        {p.token(t, "RS256", "r1", p.claims(map[string]any{"nonce": nil})), "nonce"},
		"no subject":      {p.token(t, "RS256", "r1", p.claims(map[string]any{"sub": ""})), "subject"},
		"alg none":        {p.token(t, "none", "", p.claims(nil)), "algorithm"},
		"future issue":    {p.token(t, "RS256", "r1", p.claims(map[string]any{"iat": time.Now().Add(time.Hour).Unix()})), "future"},
		"azp mismatch":    {p.token(t, "RS256", "r1", p.claims(map[string]any{"aud": []string{"client-1", "other"}, "azp": "other"})), "authorized party"},
		"garbage":         {"a.b", "malformed"},
	}
	for name, c := range bad {
		if _, err := VerifyIDToken(ctx, p.md, c.token, "client-1", "n1", now); err == nil || !strings.Contains(err.Error(), c.want) { t.Errorf("%s: err=%v, want it to mention %q", name, err, c.want) }
	}
	// multiple audiences with the right azp are fine
	if _, err := VerifyIDToken(ctx, p.md, p.token(t, "RS256", "r1", p.claims(map[string]any{"aud": []string{"client-1", "other"}, "azp": "client-1"})), "client-1", "n1", now); err != nil { t.Errorf("valid multi-audience token: %v", err) }

	// signature from a different key, and a payload swapped under a valid signature
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := &provider{server: p.server, rsaKey: other, ecKey: p.ecKey}
	if _, err := VerifyIDToken(ctx, p.md, forged.token(t, "RS256", "r1", p.claims(nil)), "client-1", "n1", now); err == nil || !strings.Contains(err.Error(), "signature") { t.Errorf("forged signature: %v", err) }
	good := strings.Split(p.token(t, "RS256", "r1", p.claims(nil)), ".")
	evil := strings.Split(p.token(t, "RS256", "r1", p.claims(map[string]any{"sub": "admin"})), ".")
	if _, err := VerifyIDToken(ctx, p.md, good[0]+"."+evil[1]+"."+good[2], "client-1", "n1", now); err == nil { t.Error("a swapped payload verified") }
	// an RS256 header cannot be satisfied by the EC key (algorithm confusion)
	if _, err := VerifyIDToken(ctx, p.md, p.token(t, "ES256", "r1", p.claims(nil)), "client-1", "n1", now); err == nil { t.Error("kid/alg confusion accepted") }
}

func TestDiscoverRejectsMismatchedIssuerAndInsecureEndpoints(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": "https://other.example", "authorization_endpoint": server.URL + "/a", "token_endpoint": server.URL + "/t", "jwks_uri": server.URL + "/j"})
	})
	if _, err := Discover(context.Background(), server.URL); err == nil || !strings.Contains(err.Error(), "issuer") { t.Errorf("issuer mismatch: %v", err) }
	if _, err := Discover(context.Background(), "http://idp.example.com"); err == nil { t.Error("plain HTTP issuer accepted") }
	if _, err := Discover(context.Background(), "https://user:pw@idp.example.com"); err == nil { t.Error("credentials in issuer accepted") }
}

func TestPKCEAndAuthURL(t *testing.T) {
	// RFC 7636 appendix B test vector
	if got := Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" { t.Errorf("challenge %q", got) }
	u := AuthURL(Metadata{AuthorizationEndpoint: "https://idp.example.com/auth"}, "cid", "https://sso.example.com/cb", "openid email", "st", "no", "ch")
	for _, want := range []string{"response_type=code", "client_id=cid", "code_challenge=ch", "code_challenge_method=S256", "state=st", "nonce=no", "scope=openid+email"} {
		if !strings.Contains(u, want) { t.Errorf("auth URL lacks %q: %s", want, u) }
	}
}
