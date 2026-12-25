package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
)

type Credential struct {
	ID         string
	PublicKey  []byte
	Algorithm  int64
	SignCount  uint32
	Transports []string
	AAGUID     string
}

type Assertion struct {
	ID                string
	RawID             []byte
	ClientData        []byte
	AuthenticatorData []byte
	Signature         []byte
	UserHandle        []byte
	Challenge         string
}

type creationResponse struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string   `json:"clientDataJSON"`
		AttestationObject string   `json:"attestationObject"`
		Transports        []string `json:"transports"`
	} `json:"response"`
}

type assertionResponse struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"response"`
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func RelyingParty(issuer string) (origin, id string, err error) {
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", "", fmt.Errorf("invalid WebAuthn issuer")
	}
	return parsed.Scheme + "://" + parsed.Host, parsed.Hostname(), nil
}

func RegistrationOptions(challenge, rpID, rpName, userID, username, displayName string, excluded []string) map[string]any {
	exclude := make([]map[string]any, 0, len(excluded))
	for _, id := range excluded {
		exclude = append(exclude, map[string]any{"type": "public-key", "id": id})
	}
	return map[string]any{"publicKey": map[string]any{
		"challenge":              challenge,
		"rp":                     map[string]any{"id": rpID, "name": rpName},
		"user":                   map[string]any{"id": base64.RawURLEncoding.EncodeToString([]byte(userID)), "name": username, "displayName": displayName},
		"pubKeyCredParams":       []map[string]any{{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -257}},
		"timeout":                300000,
		"attestation":            "none",
		"authenticatorSelection": map[string]any{"residentKey": "preferred", "userVerification": "required"},
		"excludeCredentials":     exclude,
	}}
}

func AuthenticationOptions(challenge, rpID string, allowed []string) map[string]any {
	credentials := make([]map[string]any, 0, len(allowed))
	for _, id := range allowed {
		credentials = append(credentials, map[string]any{"type": "public-key", "id": id})
	}
	options := map[string]any{"challenge": challenge, "rpId": rpID, "timeout": 300000, "userVerification": "required"}
	// No allowed credentials means the authenticator offers the passkeys it holds for this site, so no username is needed.
	if len(credentials) > 0 {
		options["allowCredentials"] = credentials
	}
	return map[string]any{"publicKey": options}
}

func VerifyRegistration(raw []byte, expectedChallenge, expectedOrigin, rpID string) (Credential, error) {
	var response creationResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return Credential{}, fmt.Errorf("invalid passkey response")
	}
	if response.Type != "public-key" {
		return Credential{}, fmt.Errorf("invalid passkey credential type")
	}
	rawID, err := decode(response.RawID)
	if err != nil || len(rawID) == 0 || len(rawID) > 1023 {
		return Credential{}, fmt.Errorf("invalid passkey credential ID")
	}
	if response.ID != base64.RawURLEncoding.EncodeToString(rawID) {
		return Credential{}, fmt.Errorf("passkey credential ID mismatch")
	}
	clientJSON, err := decode(response.Response.ClientDataJSON)
	if err != nil {
		return Credential{}, fmt.Errorf("invalid passkey client data")
	}
	if _, err = verifyClientData(clientJSON, "webauthn.create", expectedChallenge, expectedOrigin); err != nil {
		return Credential{}, err
	}
	object, err := decode(response.Response.AttestationObject)
	if err != nil {
		return Credential{}, fmt.Errorf("invalid passkey attestation")
	}
	root, used, err := decodeCBOR(object)
	if err != nil || used != len(object) {
		return Credential{}, fmt.Errorf("invalid passkey attestation object")
	}
	attestation, ok := root.(map[any]any)
	if !ok {
		return Credential{}, fmt.Errorf("invalid passkey attestation map")
	}
	format, _ := attestation["fmt"].(string)
	if format != "none" {
		return Credential{}, fmt.Errorf("unsupported passkey attestation format %q", format)
	}
	statement, ok := attestation["attStmt"].(map[any]any)
	if !ok || len(statement) != 0 {
		return Credential{}, fmt.Errorf("invalid none attestation statement")
	}
	authData, ok := attestation["authData"].([]byte)
	if !ok {
		return Credential{}, fmt.Errorf("missing passkey authenticator data")
	}
	parsed, err := parseAuthenticatorData(authData, rpID, true)
	if err != nil {
		return Credential{}, err
	}
	if !bytes.Equal(parsed.CredentialID, rawID) {
		return Credential{}, fmt.Errorf("attested credential ID mismatch")
	}
	algorithm, err := coseAlgorithm(parsed.PublicKey)
	if err != nil {
		return Credential{}, err
	}
	return Credential{ID: response.ID, PublicKey: parsed.PublicKey, Algorithm: algorithm, SignCount: parsed.SignCount, Transports: response.Response.Transports, AAGUID: base64.RawURLEncoding.EncodeToString(parsed.AAGUID)}, nil
}

func RegistrationChallenge(raw []byte) (string, error) {
	var response creationResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return "", fmt.Errorf("invalid passkey response")
	}
	clientJSON, err := decode(response.Response.ClientDataJSON)
	if err != nil {
		return "", fmt.Errorf("invalid passkey client data")
	}
	var client clientData
	if json.Unmarshal(clientJSON, &client) != nil || client.Challenge == "" {
		return "", fmt.Errorf("invalid passkey client data")
	}
	return client.Challenge, nil
}

func ParseAssertion(raw []byte) (Assertion, error) {
	var response assertionResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return Assertion{}, fmt.Errorf("invalid passkey response")
	}
	if response.Type != "public-key" {
		return Assertion{}, fmt.Errorf("invalid passkey credential type")
	}
	rawID, err := decode(response.RawID)
	if err != nil || len(rawID) == 0 || len(rawID) > 1023 {
		return Assertion{}, fmt.Errorf("invalid passkey credential ID")
	}
	if response.ID != base64.RawURLEncoding.EncodeToString(rawID) {
		return Assertion{}, fmt.Errorf("passkey credential ID mismatch")
	}
	clientJSON, err := decode(response.Response.ClientDataJSON)
	if err != nil {
		return Assertion{}, fmt.Errorf("invalid passkey client data")
	}
	var client clientData
	if json.Unmarshal(clientJSON, &client) != nil || client.Challenge == "" {
		return Assertion{}, fmt.Errorf("invalid passkey client data")
	}
	authData, err := decode(response.Response.AuthenticatorData)
	if err != nil {
		return Assertion{}, fmt.Errorf("invalid authenticator data")
	}
	signature, err := decode(response.Response.Signature)
	if err != nil {
		return Assertion{}, fmt.Errorf("invalid passkey signature")
	}
	userHandle, err := decodeOptional(response.Response.UserHandle)
	if err != nil {
		return Assertion{}, fmt.Errorf("invalid passkey user handle")
	}
	return Assertion{ID: response.ID, RawID: rawID, ClientData: clientJSON, AuthenticatorData: authData, Signature: signature, UserHandle: userHandle, Challenge: client.Challenge}, nil
}

func VerifyAssertion(assertion Assertion, credential Credential, expectedChallenge, expectedOrigin, rpID, expectedUserID string) (uint32, error) {
	if assertion.ID != credential.ID {
		return 0, fmt.Errorf("passkey credential mismatch")
	}
	if _, err := verifyClientData(assertion.ClientData, "webauthn.get", expectedChallenge, expectedOrigin); err != nil {
		return 0, err
	}
	parsed, err := parseAuthenticatorData(assertion.AuthenticatorData, rpID, false)
	if err != nil {
		return 0, err
	}
	if len(assertion.UserHandle) > 0 && !bytes.Equal(assertion.UserHandle, []byte(expectedUserID)) {
		return 0, fmt.Errorf("passkey user handle mismatch")
	}
	clientHash := sha256.Sum256(assertion.ClientData)
	signed := append(append([]byte(nil), assertion.AuthenticatorData...), clientHash[:]...)
	if err = verifySignature(credential.PublicKey, credential.Algorithm, signed, assertion.Signature); err != nil {
		return 0, err
	}
	// A counter that drops to zero after having advanced is as suspect as one that fails to advance (cloned authenticator).
	if credential.SignCount != 0 && parsed.SignCount <= credential.SignCount {
		return 0, fmt.Errorf("passkey signature counter did not advance")
	}
	return parsed.SignCount, nil
}

func verifyClientData(raw []byte, ceremony, challenge, origin string) (clientData, error) {
	var data clientData
	if err := json.Unmarshal(raw, &data); err != nil {
		return data, fmt.Errorf("invalid passkey client data")
	}
	if data.Type != ceremony || data.Challenge != challenge || data.Origin != origin || data.CrossOrigin {
		return data, fmt.Errorf("passkey challenge or origin mismatch")
	}
	return data, nil
}

type authenticatorData struct {
	Flags                           byte
	SignCount                       uint32
	AAGUID, CredentialID, PublicKey []byte
}

func parseAuthenticatorData(raw []byte, rpID string, registration bool) (authenticatorData, error) {
	if len(raw) < 37 {
		return authenticatorData{}, fmt.Errorf("authenticator data is too short")
	}
	expected := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(raw[:32], expected[:]) {
		return authenticatorData{}, fmt.Errorf("passkey relying-party ID mismatch")
	}
	result := authenticatorData{Flags: raw[32], SignCount: binary.BigEndian.Uint32(raw[33:37])}
	if result.Flags&0x01 == 0 {
		return authenticatorData{}, fmt.Errorf("passkey user presence is required")
	}
	if result.Flags&0x04 == 0 {
		return authenticatorData{}, fmt.Errorf("passkey user verification is required")
	}
	if !registration {
		return result, nil
	}
	if result.Flags&0x40 == 0 || len(raw) < 55 {
		return authenticatorData{}, fmt.Errorf("attested credential data is missing")
	}
	result.AAGUID = append([]byte(nil), raw[37:53]...)
	length := int(binary.BigEndian.Uint16(raw[53:55]))
	if length == 0 || len(raw) < 55+length {
		return authenticatorData{}, fmt.Errorf("invalid attested credential ID")
	}
	result.CredentialID = append([]byte(nil), raw[55:55+length]...)
	_, used, err := decodeCBOR(raw[55+length:])
	if err != nil {
		return authenticatorData{}, fmt.Errorf("invalid credential public key")
	}
	result.PublicKey = append([]byte(nil), raw[55+length:55+length+used]...)
	return result, nil
}

func coseAlgorithm(raw []byte) (int64, error) {
	value, used, err := decodeCBOR(raw)
	if err != nil || used != len(raw) {
		return 0, fmt.Errorf("invalid credential public key")
	}
	key, ok := value.(map[any]any)
	if !ok {
		return 0, fmt.Errorf("invalid credential public key")
	}
	algorithm, ok := integer(key[uint64(3)])
	if !ok || (algorithm != -7 && algorithm != -8 && algorithm != -257) {
		return 0, fmt.Errorf("unsupported passkey algorithm")
	}
	return algorithm, nil
}

func verifySignature(raw []byte, algorithm int64, message, signature []byte) error {
	value, _, err := decodeCBOR(raw)
	if err != nil {
		return fmt.Errorf("invalid credential public key")
	}
	key, ok := value.(map[any]any)
	if !ok {
		return fmt.Errorf("invalid credential public key")
	}
	hash := sha256.Sum256(message)
	switch algorithm {
	case -7:
		x, xok := key[int64(-2)].([]byte)
		y, yok := key[int64(-3)].([]byte)
		curve, cok := integer(key[int64(-1)])
		if !xok || !yok || !cok || curve != 1 {
			return fmt.Errorf("invalid ES256 credential key")
		}
		public := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !public.Curve.IsOnCurve(public.X, public.Y) {
			return fmt.Errorf("invalid ES256 credential key")
		}
		var parts struct{ R, S *big.Int }
		var rest []byte
		if rest, err = asn1.Unmarshal(signature, &parts); err != nil || len(rest) != 0 || parts.R == nil || parts.S == nil || !ecdsa.Verify(public, hash[:], parts.R, parts.S) {
			return fmt.Errorf("invalid passkey signature")
		}
	case -8:
		x, ok := key[int64(-2)].([]byte)
		if !ok || len(x) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(x), message, signature) {
			return fmt.Errorf("invalid passkey signature")
		}
	case -257:
		n, nok := key[int64(-1)].([]byte)
		exponent, eok := key[int64(-2)].([]byte)
		if !nok || !eok || len(exponent) == 0 || len(exponent) > 4 {
			return fmt.Errorf("invalid RS256 credential key")
		}
		e := 0
		for _, item := range exponent {
			e = e<<8 + int(item)
		}
		public := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: e}
		if e < 3 || e%2 == 0 || public.N.BitLen() < 2048 {
			return fmt.Errorf("invalid RS256 credential key")
		}
		if err = rsa.VerifyPKCS1v15(public, crypto.SHA256, hash[:], signature); err != nil {
			return fmt.Errorf("invalid passkey signature")
		}
	default:
		return fmt.Errorf("unsupported passkey algorithm")
	}
	return nil
}

func decode(value string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(value) }
func decodeOptional(value string) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	return decode(value)
}
func integer(value any) (int64, bool) {
	switch v := value.(type) {
	case int64:
		return v, true
	case uint64:
		if v <= 1<<63-1 {
			return int64(v), true
		}
	}
	return 0, false
}

// maxCBORDepth bounds nesting of arrays, maps and tags: real attestation data is a few levels deep, and
// unbounded recursion lets one request exhaust the goroutine stack.
const maxCBORDepth = 16

type cborDecoder struct {
	data   []byte
	offset int
	depth  int
}

func decodeCBOR(raw []byte) (any, int, error) {
	decoder := cborDecoder{data: raw}
	value, err := decoder.item()
	return value, decoder.offset, err
}
func (d *cborDecoder) length(add byte) (uint64, error) {
	if add < 24 {
		return uint64(add), nil
	}
	sizes := map[byte]int{24: 1, 25: 2, 26: 4, 27: 8}
	size, ok := sizes[add]
	if !ok || len(d.data)-d.offset < size {
		return 0, fmt.Errorf("unsupported CBOR length")
	}
	var value uint64
	for range size {
		value = value<<8 | uint64(d.data[d.offset])
		d.offset++
	}
	return value, nil
}
func (d *cborDecoder) item() (any, error) {
	d.depth++
	defer func() { d.depth-- }()
	if d.depth > maxCBORDepth {
		return nil, fmt.Errorf("CBOR nested too deeply")
	}
	if d.offset >= len(d.data) {
		return nil, fmt.Errorf("truncated CBOR")
	}
	head := d.data[d.offset]
	d.offset++
	major, add := head>>5, head&31
	length, err := d.length(add)
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		return length, nil
	case 1:
		if length > 1<<63-1 {
			return nil, fmt.Errorf("CBOR integer overflow")
		}
		return -1 - int64(length), nil
	case 2, 3:
		if length > uint64(len(d.data)-d.offset) {
			return nil, fmt.Errorf("truncated CBOR value")
		}
		raw := append([]byte(nil), d.data[d.offset:d.offset+int(length)]...)
		d.offset += int(length)
		if major == 3 {
			return string(raw), nil
		}
		return raw, nil
	case 4:
		if length > uint64(len(d.data)-d.offset) {
			return nil, fmt.Errorf("invalid CBOR array length")
		}
		values := make([]any, 0, int(length))
		for range length {
			value, e := d.item()
			if e != nil {
				return nil, e
			}
			values = append(values, value)
		}
		return values, nil
	case 5:
		if length > uint64((len(d.data)-d.offset)/2) {
			return nil, fmt.Errorf("invalid CBOR map length")
		}
		values := make(map[any]any, int(length))
		for range length {
			key, e := d.item()
			if e != nil {
				return nil, e
			}
			switch key.(type) {
			case string, int64, uint64, bool:
			default:
				return nil, fmt.Errorf("unsupported CBOR map key")
			}
			value, e := d.item()
			if e != nil {
				return nil, e
			}
			values[key] = value
		}
		return values, nil
	case 6:
		return d.item()
	case 7:
		if add == 20 {
			return false, nil
		}
		if add == 21 {
			return true, nil
		}
		if add == 22 {
			return nil, nil
		}
	}
	return nil, fmt.Errorf("unsupported CBOR value")
}
