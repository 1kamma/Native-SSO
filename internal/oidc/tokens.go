package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	"nativesso/internal/domain"
)

var rawURL = base64.RawURLEncoding

func SignIDToken(key *rsa.PrivateKey, kid, issuer, audience, nonce string, user domain.User, now time.Time, extra map[string]any) (string, error) {
	header, err := json.Marshal(map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"})
	if err != nil { return "", err }
	claims := map[string]any{
		"iss": issuer, "sub": user.ID, "aud": audience,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"preferred_username": user.Username, "name": user.DisplayName,
	}
	if user.Email != "" { claims["email"] = user.Email; claims["email_verified"] = false }
	// Custom claims may replace profile claims but never protocol claims.
	for k, v := range extra {
		switch k {
		case "iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "azp", "jti": continue
		}
		claims[k] = v
	}
	if nonce != "" { claims["nonce"] = nonce }
	payload, err := json.Marshal(claims)
	if err != nil { return "", err }
	unsigned := rawURL.EncodeToString(header) + "." + rawURL.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil { return "", err }
	return unsigned + "." + rawURL.EncodeToString(signature), nil
}

// AccessTokenHash returns the at_hash claim: the base64url encoding of the left
// half of the SHA-256 digest of the access token.
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return rawURL.EncodeToString(sum[:len(sum)/2])
}

func PublicJWK(key *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
		"n": rawURL.EncodeToString(key.N.Bytes()),
		"e": rawURL.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

func VerifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 { return false }
	digest := sha256.Sum256([]byte(verifier))
	return rawURL.EncodeToString(digest[:]) == challenge
}

func ContainsScope(scopes, wanted string) bool {
	for _, value := range splitSpace(scopes) { if value == wanted { return true } }
	return false
}

func NormalizeScopes(scopes string) (string, error) {
	allowed := map[string]bool{"openid": true, "profile": true, "email": true, "groups": true, "offline_access": true}
	seen := map[string]bool{}
	result := ""
	for _, value := range splitSpace(scopes) {
		if !allowed[value] { return "", fmt.Errorf("unsupported scope %q", value) }
		if !seen[value] {
			if result != "" { result += " " }
			result += value
			seen[value] = true
		}
	}
	if !seen["openid"] { return "", fmt.Errorf("openid scope is required") }
	return result, nil
}

func splitSpace(value string) []string {
	var result []string
	current := ""
	for _, r := range value {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			if current != "" { result = append(result, current); current = "" }
		} else { current += string(r) }
	}
	if current != "" { result = append(result, current) }
	return result
}
