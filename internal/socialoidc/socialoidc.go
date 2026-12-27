// Package socialoidc is an OpenID Connect relying party: discovery, the
// authorization-code flow with PKCE, and strict ID token validation.
package socialoidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"nativesso/internal/debugtrace"
	"net/http"
	"net/url"
	"strings"
	"time"

	"nativesso/internal/safehttp"
)

var client = func() *http.Client {
	c := safehttp.New(15 * time.Second)
	c.Transport = debugtrace.ContextTransport(c.Transport)
	return c
}()

var raw = base64.RawURLEncoding

// Metadata is the part of the provider's discovery document that is used.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func getJSON(ctx context.Context, target string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", target, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(into)
}

// Discover loads and validates the provider's metadata. The advertised issuer
// must equal the configured one, and every endpoint must pass the URL policy.
func Discover(ctx context.Context, issuer string) (Metadata, error) {
	issuer = strings.TrimRight(issuer, "/")
	if err := safehttp.CheckURL(issuer); err != nil {
		return Metadata{}, err
	}
	var md Metadata
	if err := getJSON(ctx, issuer+"/.well-known/openid-configuration", &md); err != nil {
		return Metadata{}, fmt.Errorf("discovery failed: %w", err)
	}
	if strings.TrimRight(md.Issuer, "/") != issuer {
		return Metadata{}, fmt.Errorf("discovery document names issuer %q, expected %q", md.Issuer, issuer)
	}
	for _, endpoint := range []string{md.AuthorizationEndpoint, md.TokenEndpoint, md.JWKSURI} {
		if err := safehttp.CheckURL(endpoint); err != nil {
			return Metadata{}, fmt.Errorf("discovery endpoint: %w", err)
		}
	}
	return md, nil
}

// Challenge derives the S256 PKCE challenge from a verifier.
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return raw.EncodeToString(sum[:])
}

// AuthURL builds the authorization request.
func AuthURL(md Metadata, clientID, redirectURI, scope, state, nonce, challenge string) string {
	q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirectURI}, "scope": {scope}, "state": {state}, "nonce": {nonce}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	sep := "?"
	if strings.Contains(md.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return md.AuthorizationEndpoint + sep + q.Encode()
}

// Exchange trades an authorization code for an ID token.
func Exchange(ctx context.Context, md Metadata, clientID, secret, code, redirectURI, verifier string) (string, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "client_id": {clientID}, "code_verifier": {verifier}}
	if secret != "" {
		form.Set("client_secret", secret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, md.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return "", fmt.Errorf("token endpoint returned invalid JSON")
	}
	if resp.StatusCode != http.StatusOK || body.IDToken == "" {
		return "", fmt.Errorf("token endpoint refused the code (%s %s)", resp.Status, body.Error)
	}
	return body.IDToken, nil
}

// Claims are the identity claims taken from a verified ID token.
type Claims struct {
	Subject, Email, Name, PreferredUsername string
	EmailVerified                           bool
}

type jwk struct {
	Kty, Kid, Crv, N, E, X, Y string
}

func (k jwk) publicKey() (any, string, error) {
	b64 := func(s string) (*big.Int, error) {
		d, err := raw.DecodeString(s)
		return new(big.Int).SetBytes(d), err
	}
	switch k.Kty {
	case "RSA":
		n, err1 := b64(k.N)
		e, err2 := b64(k.E)
		if err1 != nil || err2 != nil || !e.IsInt64() || n.BitLen() < 2048 {
			return nil, "", fmt.Errorf("unusable RSA key")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, "RS256", nil
	case "EC":
		x, err1 := b64(k.X)
		y, err2 := b64(k.Y)
		if err1 != nil || err2 != nil || k.Crv != "P-256" {
			return nil, "", fmt.Errorf("unusable EC key")
		}
		key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
		if !key.Curve.IsOnCurve(x, y) {
			return nil, "", fmt.Errorf("EC point is not on the curve")
		}
		return key, "ES256", nil
	}
	return nil, "", fmt.Errorf("unsupported key type %q", k.Kty)
}

// VerifyIDToken checks signature (RS256 or ES256 only), issuer, audience,
// authorized party, expiry and nonce, and returns the identity claims.
func VerifyIDToken(ctx context.Context, md Metadata, token, clientID, nonce string, now time.Time) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, fmt.Errorf("malformed ID token")
	}
	var header struct{ Alg, Kid string }
	hb, err := raw.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &header) != nil {
		return Claims{}, fmt.Errorf("malformed ID token header")
	}
	if header.Alg != "RS256" && header.Alg != "ES256" {
		return Claims{}, fmt.Errorf("ID token algorithm %q is not accepted", header.Alg)
	}
	var set struct{ Keys []jwk }
	if err = getJSON(ctx, md.JWKSURI, &set); err != nil {
		return Claims{}, fmt.Errorf("could not load signing keys: %w", err)
	}
	sig, err := raw.DecodeString(parts[2])
	if err != nil {
		return Claims{}, fmt.Errorf("malformed signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	verified := false
	for _, k := range set.Keys {
		if header.Kid != "" && k.Kid != "" && k.Kid != header.Kid {
			continue
		}
		pub, alg, kerr := k.publicKey()
		if kerr != nil || alg != header.Alg {
			continue
		}
		switch key := pub.(type) {
		case *rsa.PublicKey:
			verified = rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) == nil
		case *ecdsa.PublicKey:
			verified = len(sig) == 64 && ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
		}
		if verified {
			break
		}
	}
	if !verified {
		return Claims{}, fmt.Errorf("ID token signature is invalid")
	}
	pb, err := raw.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("malformed ID token payload")
	}
	var c struct {
		Iss, Sub, Nonce, Azp, Email, Name string
		PreferredUsername                 string `json:"preferred_username"`
		EmailVerified                     any    `json:"email_verified"`
		Aud                               any
		Exp, Iat                          float64
	}
	if err = json.Unmarshal(pb, &c); err != nil {
		return Claims{}, fmt.Errorf("malformed ID token claims")
	}
	if strings.TrimRight(c.Iss, "/") != strings.TrimRight(md.Issuer, "/") {
		return Claims{}, fmt.Errorf("ID token issuer mismatch")
	}
	audiences := []string{}
	switch a := c.Aud.(type) {
	case string:
		audiences = []string{a}
	case []any:
		for _, v := range a {
			if s, ok := v.(string); ok {
				audiences = append(audiences, s)
			}
		}
	}
	found := false
	for _, a := range audiences {
		if a == clientID {
			found = true
		}
	}
	if !found {
		return Claims{}, fmt.Errorf("ID token audience does not include this client")
	}
	if len(audiences) > 1 && c.Azp != clientID {
		return Claims{}, fmt.Errorf("ID token authorized party mismatch")
	}
	if c.Exp == 0 || now.After(time.Unix(int64(c.Exp), 0).Add(time.Minute)) {
		return Claims{}, fmt.Errorf("ID token has expired")
	}
	if c.Iat != 0 && time.Unix(int64(c.Iat), 0).After(now.Add(5*time.Minute)) {
		return Claims{}, fmt.Errorf("ID token was issued in the future")
	}
	if nonce == "" || c.Nonce != nonce {
		return Claims{}, fmt.Errorf("ID token nonce mismatch")
	}
	if c.Sub == "" || len(c.Sub) > 255 {
		return Claims{}, fmt.Errorf("ID token has no usable subject")
	}
	verifiedEmail := false
	switch v := c.EmailVerified.(type) {
	case bool:
		verifiedEmail = v
	case string:
		verifiedEmail = strings.EqualFold(v, "true")
	}
	return Claims{Subject: c.Sub, Email: strings.TrimSpace(c.Email), Name: strings.TrimSpace(c.Name), PreferredUsername: strings.TrimSpace(c.PreferredUsername), EmailVerified: verifiedEmail}, nil
}
