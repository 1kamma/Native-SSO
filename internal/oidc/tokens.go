package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/keys"
)

var rawURL = base64.RawURLEncoding

// SignIDToken signs with the key's own algorithm: RS256, ES256/ES384/ES512 or EdDSA.
func SignIDToken(key crypto.Signer, kid, issuer, audience, nonce string, user domain.User, now time.Time, extra map[string]any) (string, error) {
	return SignIDTokenForScope(key, kid, issuer, audience, nonce, user, now, extra, "openid profile email")
}

// SignIDTokenForScope is SignIDToken limited to the claims the granted scope allows: preferred_username and name
// need "profile", email needs "email". A client that asked only for "openid" learns the subject and nothing else.
func SignIDTokenForScope(key crypto.Signer, kid, issuer, audience, nonce string, user domain.User, now time.Time, extra map[string]any, scope string) (string, error) {
	alg, err := keys.For(key.Public())
	if err != nil {
		return "", err
	}
	header, err := json.Marshal(map[string]any{"alg": alg.JWS, "kid": kid, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	claims := map[string]any{
		"iss": issuer, "sub": user.ID, "aud": audience,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	if ContainsScope(scope, "profile") {
		claims["preferred_username"], claims["name"] = user.Username, user.DisplayName
	}
	if user.Email != "" && ContainsScope(scope, "email") {
		claims["email"] = user.Email
		claims["email_verified"] = user.EmailVerified
	}
	// Custom claims may replace profile claims but never protocol claims.
	for k, v := range extra {
		switch k {
		case "iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "azp", "jti", "email_verified":
			continue
		case "email":
			// A mapped address other than the user's own is not the one that was verified (FE-9).
			if v != user.Email {
				claims["email_verified"] = false
			}
		}
		claims[k] = v
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := rawURL.EncodeToString(header) + "." + rawURL.EncodeToString(payload)
	signature, err := keys.Sign(key, alg, []byte(unsigned))
	if err != nil {
		return "", err
	}
	return unsigned + "." + rawURL.EncodeToString(signature), nil
}

// AccessTokenHash returns the at_hash claim: the base64url encoding of the left
// half of the digest of the access token, using the hash of the ID token's
// signing algorithm (SHA-256 for RS256/ES256, SHA-384 for ES384, SHA-512 for
// ES512 and EdDSA).
func AccessTokenHash(accessToken string, alg keys.Algorithm) string {
	h := alg.Hash
	if h == 0 {
		h = crypto.SHA512
	}
	hash := h.New()
	hash.Write([]byte(accessToken))
	sum := hash.Sum(nil)
	return rawURL.EncodeToString(sum[:len(sum)/2])
}

// PublicJWK describes a verification key as a JSON Web Key: RSA, EC (P-256,
// P-384, P-521) or OKP (Ed25519).
func PublicJWK(pub crypto.PublicKey, kid string) map[string]any {
	alg, err := keys.For(pub)
	if err != nil {
		return nil
	}
	jwk := map[string]any{"use": "sig", "alg": alg.JWS, "kid": kid}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		jwk["kty"], jwk["n"], jwk["e"] = "RSA", rawURL.EncodeToString(k.N.Bytes()), rawURL.EncodeToString(big.NewInt(int64(k.E)).Bytes())
	case *ecdsa.PublicKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		x, y := make([]byte, size), make([]byte, size)
		k.X.FillBytes(x)
		k.Y.FillBytes(y)
		jwk["kty"], jwk["crv"], jwk["x"], jwk["y"] = "EC", k.Curve.Params().Name, rawURL.EncodeToString(x), rawURL.EncodeToString(y)
	case ed25519.PublicKey:
		jwk["kty"], jwk["crv"], jwk["x"] = "OKP", "Ed25519", rawURL.EncodeToString(k)
	}
	return jwk
}

func VerifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	return rawURL.EncodeToString(digest[:]) == challenge
}

func ContainsScope(scopes, wanted string) bool {
	for _, value := range splitSpace(scopes) {
		if value == wanted {
			return true
		}
	}
	return false
}

func NormalizeScopes(scopes string) (string, error) {
	allowed := map[string]bool{"openid": true, "profile": true, "email": true, "groups": true, "offline_access": true}
	seen := map[string]bool{}
	result := ""
	for _, value := range splitSpace(scopes) {
		if !allowed[value] {
			return "", fmt.Errorf("unsupported scope %q", value)
		}
		if !seen[value] {
			if result != "" {
				result += " "
			}
			result += value
			seen[value] = true
		}
	}
	if !seen["openid"] {
		return "", fmt.Errorf("openid scope is required")
	}
	return result, nil
}

func splitSpace(value string) []string {
	var result []string
	current := ""
	for _, r := range value {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			if current != "" {
				result = append(result, current)
				current = ""
			}
		} else {
			current += string(r)
		}
	}
	if current != "" {
		result = append(result, current)
	}
	return result
}
