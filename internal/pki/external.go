package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"nativesso/internal/safehttp"
)

// ExternalSigner is a crypto.Signer whose private key never reaches NativeSSO:
// each signature is requested from a signing service (an HSM gateway, cloud KMS
// proxy or your own service) over HTTPS.
//
// Protocol, with an "Authorization: Bearer <token>" header on every call:
//
//	GET  {url}/public-key  -> PEM (PKIX "PUBLIC KEY" or a CERTIFICATE)
//	POST {url}/sign        <- {"hash":"SHA-256","digest":"<base64>"}
//	                       -> {"signature":"<base64>"}
//
// Signatures are ASN.1 DER for ECDSA and PKCS#1 v1.5 for RSA. Ed25519 and RSA-PSS
// are not supported because they do not sign a pre-computed digest in the same way.
type ExternalSigner struct {
	url, token string
	public     crypto.PublicKey
	client     *http.Client
}

var hashNames = map[crypto.Hash]string{crypto.SHA256: "SHA-256", crypto.SHA384: "SHA-384", crypto.SHA512: "SHA-512"}

// NewExternalSigner contacts the service and reads its public key.
func NewExternalSigner(ctx context.Context, baseURL, token string) (*ExternalSigner, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if err := safehttp.CheckURL(baseURL); err != nil { return nil, err }
	if strings.TrimSpace(token) == "" { return nil, fmt.Errorf("a bearer token is required") }
	s := &ExternalSigner{url: baseURL, token: token, client: safehttp.New(20 * time.Second)}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/public-key", nil)
	if err != nil { return nil, err }
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.client.Do(req)
	if err != nil { return nil, fmt.Errorf("signing service: %w", err) }
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK { return nil, fmt.Errorf("signing service answered %s", resp.Status) }
	block, _ := pem.Decode(body)
	if block == nil { return nil, fmt.Errorf("the signing service did not return PEM") }
	switch block.Type {
	case "CERTIFICATE":
		cert, perr := x509.ParseCertificate(block.Bytes)
		if perr != nil { return nil, perr }
		s.public = cert.PublicKey
	default:
		if s.public, err = x509.ParsePKIXPublicKey(block.Bytes); err != nil { return nil, fmt.Errorf("invalid public key: %w", err) }
	}
	switch s.public.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return nil, fmt.Errorf("unsupported key type %T (RSA and ECDSA only)", s.public)
	}
	return s, nil
}

func (s *ExternalSigner) Public() crypto.PublicKey { return s.public }

// Sign asks the service to sign digest.
func (s *ExternalSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	name, ok := hashNames[opts.HashFunc()]
	if !ok { return nil, fmt.Errorf("unsupported hash for external signing") }
	if _, pss := opts.(*rsa.PSSOptions); pss { return nil, fmt.Errorf("RSA-PSS is not supported by the external signer protocol") }
	payload, _ := json.Marshal(map[string]string{"hash": name, "digest": base64.StdEncoding.EncodeToString(digest)})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url+"/sign", bytes.NewReader(payload))
	if err != nil { return nil, err }
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil { return nil, fmt.Errorf("signing service: %w", err) }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK { return nil, fmt.Errorf("signing service answered %s", resp.Status) }
	var out struct{ Signature string `json:"signature"` }
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil { return nil, fmt.Errorf("signing service returned invalid JSON") }
	sig, err := base64.StdEncoding.DecodeString(out.Signature)
	if err != nil || len(sig) == 0 { return nil, fmt.Errorf("signing service returned no signature") }
	return sig, nil
}
