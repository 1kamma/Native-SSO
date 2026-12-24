package httpserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"nativesso/internal/domain"
	"nativesso/internal/mfa"
)

// softKey is a software authenticator holding one ES256 passkey.
type softKey struct {
	id      string
	private *ecdsa.PrivateKey
	cose    []byte
}

func cborHeadT(major byte, v uint64) []byte {
	if v < 24 {
		return []byte{major<<5 | byte(v)}
	}
	return []byte{major<<5 | 24, byte(v)}
}
func cborIntT(v int64) []byte {
	if v >= 0 {
		return cborHeadT(0, uint64(v))
	}
	return cborHeadT(1, uint64(-1-v))
}
func cborBytesT(b []byte) []byte { return append(cborHeadT(2, uint64(len(b))), b...) }
func padT(b []byte) []byte       { out := make([]byte, 32); copy(out[32-len(b):], b); return out }

func newSoftKey(t *testing.T) softKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cose := append([]byte{0xa5}, cborIntT(1)...)
	cose = append(cose, cborIntT(2)...)
	cose = append(cose, cborIntT(3)...)
	cose = append(cose, cborIntT(-7)...)
	cose = append(cose, cborIntT(-1)...)
	cose = append(cose, cborIntT(1)...)
	cose = append(cose, cborIntT(-2)...)
	cose = append(cose, cborBytesT(padT(k.X.Bytes()))...)
	cose = append(cose, cborIntT(-3)...)
	cose = append(cose, cborBytesT(padT(k.Y.Bytes()))...)
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return softKey{id: base64.RawURLEncoding.EncodeToString(id), private: k, cose: cose}
}

// assertion answers a sign-in challenge. userHandle is what the authenticator returns for a discoverable passkey.
func (k softKey) assertion(t *testing.T, issuer, challenge string, count uint32, userHandle string) string {
	t.Helper()
	u, _ := url.Parse(issuer)
	rpHash := sha256.Sum256([]byte(u.Hostname()))
	auth := append(append([]byte(nil), rpHash[:]...), 0x05, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(auth[33:37], count)
	client, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": u.Scheme + "://" + u.Host, "crossOrigin": false})
	hash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte(nil), auth...), hash[:]...))
	r, s, err := ecdsa.Sign(rand.Reader, k.private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	response := map[string]any{"clientDataJSON": base64.RawURLEncoding.EncodeToString(client), "authenticatorData": base64.RawURLEncoding.EncodeToString(auth), "signature": base64.RawURLEncoding.EncodeToString(sig)}
	if userHandle != "" {
		response["userHandle"] = base64.RawURLEncoding.EncodeToString([]byte(userHandle))
	}
	out, _ := json.Marshal(map[string]any{"id": k.id, "rawId": k.id, "type": "public-key", "response": response})
	return string(out)
}

func TestPasskeySignInWithoutUsername(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	if err := f.db.CreateUser(ctx, admin.ID, "bea", "bea@example.com", "Bea", "correct horse battery 9", ""); err != nil {
		t.Fatal(err)
	}
	bea, _ := f.db.UserByUsername(ctx, "bea")
	key, other := newSoftKey(t), newSoftKey(t)
	for _, c := range []struct {
		k     softKey
		owner string
		name  string
	}{{key, bea.ID, "Bea's phone"}, {other, admin.ID, "Admin key"}} {
		if err := f.db.CreatePasskeyCredential(ctx, c.owner, domain.PasskeyCredential{ID: c.k.id, UserID: c.owner, Name: c.name, PublicKey: c.k.cose, Algorithm: -7}, ""); err != nil {
			t.Fatal(err)
		}
	}

	_, page := f.page("/login")
	csrf := f.hidden(page, "csrf")
	begin := func(values url.Values) (*http.Response, string) {
		values.Set("csrf", csrf)
		return f.postForm("/login/passkey/begin", values, false)
	}
	finish := func(credential string) (*http.Response, string) {
		return f.postForm("/login/passkey/finish", url.Values{"csrf": {csrf}, "credential": {credential}}, false)
	}
	challengeOf := func(body string) string {
		var o struct {
			PublicKey struct {
				Challenge        string
				AllowCredentials []any
			} `json:"publicKey"`
		}
		if err := json.Unmarshal([]byte(body), &o); err != nil || o.PublicKey.Challenge == "" {
			t.Fatalf("options %q: %v", body, err)
		}
		if len(o.PublicKey.AllowCredentials) != 0 {
			t.Error("a sign-in without a username must not restrict the credentials")
		}
		requireBase64URLChallenge(t, o.PublicKey.Challenge)
		return o.PublicKey.Challenge
	}

	// no username: options without allowCredentials, then the passkey names the user
	resp, body := begin(url.Values{})
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "allowCredentials") {
		t.Fatalf("begin: %d %s", resp.StatusCode, body)
	}
	challenge := challengeOf(body)
	resp, body = finish(key.assertion(t, f.issuer, challenge, 1, bea.ID))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "redirect") {
		t.Fatalf("finish: %d %s", resp.StatusCode, body)
	}
	if r, b := f.page("/account/security"); r.StatusCode != http.StatusOK || !strings.Contains(b, "Bea") {
		t.Fatalf("not signed in as Bea: %d", r.StatusCode)
	}
	// the challenge works once
	if resp, _ = finish(key.assertion(t, f.issuer, challenge, 2, bea.ID)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("replayed challenge: %d", resp.StatusCode)
	}

	fresh := func() string { _, b := begin(url.Values{"username": {""}}); return challengeOf(b) }
	// the user handle must be present and must belong to the credential
	if resp, _ = finish(key.assertion(t, f.issuer, fresh(), 3, "")); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("no user handle: %d", resp.StatusCode)
	}
	if resp, _ = finish(key.assertion(t, f.issuer, fresh(), 3, admin.ID)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("another user's handle: %d", resp.StatusCode)
	}
	// unknown credential, bad signature, wrong challenge
	stranger := newSoftKey(t)
	if resp, _ = finish(stranger.assertion(t, f.issuer, fresh(), 1, bea.ID)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown credential: %d", resp.StatusCode)
	}
	forged := key
	forged.private = stranger.private
	if resp, _ = finish(forged.assertion(t, f.issuer, fresh(), 3, bea.ID)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("forged signature: %d", resp.StatusCode)
	}
	if resp, _ = finish(key.assertion(t, f.issuer, "not-a-challenge", 3, bea.ID)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown challenge: %d", resp.StatusCode)
	}
	// a challenge made for a named user cannot be answered by someone else's passkey
	_, named := begin(url.Values{"username": {"bea"}})
	if resp, _ = finish(other.assertion(t, f.issuer, challengeOfNamed(t, named), 1, admin.ID)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("cross-user answer to a named challenge: %d", resp.StatusCode)
	}

	// a disabled account cannot sign in this way
	if err := f.db.SetUserActive(ctx, admin.ID, bea.ID, false, ""); err != nil {
		t.Fatal(err)
	}
	if resp, _ = finish(key.assertion(t, f.issuer, fresh(), 5, bea.ID)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("disabled user: %d", resp.StatusCode)
	}
	if err := f.db.SetUserActive(ctx, admin.ID, bea.ID, true, ""); err != nil {
		t.Fatal(err)
	}

	// the username path still works, and an unknown username is still refused
	if resp, body = begin(url.Values{"username": {"bea"}}); resp.StatusCode != http.StatusOK || !strings.Contains(body, "allowCredentials") {
		t.Errorf("named sign-in begin: %d %s", resp.StatusCode, body)
	}
	// A-11: an unknown name gets the same kind of answer as a real one, with a stable decoy credential, so the
	// endpoint does not reveal which accounts exist or have passkeys.
	resp, decoy1 := begin(url.Values{"username": {"nobody"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(decoy1, "allowCredentials") {
		t.Errorf("unknown username: %d %s", resp.StatusCode, decoy1)
	}
	if _, decoy2 := begin(url.Values{"username": {"nobody"}}); credentialIDs(decoy1) != credentialIDs(decoy2) || credentialIDs(decoy1) == "" {
		t.Errorf("the decoy credential is not stable: %q vs %q", credentialIDs(decoy1), credentialIDs(decoy2))
	}
	if _, other := begin(url.Values{"username": {"nobody-else"}}); credentialIDs(other) == credentialIDs(decoy1) {
		t.Error("two unknown names share a decoy credential")
	}
	namedChallenge := challengeOfNamed(t, func() string { _, b := begin(url.Values{"username": {"bea"}}); return b }())
	if resp, _ = finish(key.assertion(t, f.issuer, namedChallenge, 6, "")); resp.StatusCode != http.StatusOK {
		t.Errorf("named sign-in finish: %d", resp.StatusCode)
	}
}

func challengeOfNamed(t *testing.T, body string) string {
	t.Helper()
	var o struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(body), &o); err != nil || o.PublicKey.Challenge == "" {
		t.Fatalf("options %q: %v", body, err)
	}
	requireBase64URLChallenge(t, o.PublicKey.Challenge)
	return o.PublicKey.Challenge
}

// requireBase64URLChallenge: the page decodes the challenge as base64url (atob) before handing the bytes to the
// authenticator, which echoes them in the same encoding. A challenge with any other character, such as the dots of a
// signed token, cannot be used by a browser at all.
func requireBase64URLChallenge(t *testing.T, challenge string) {
	t.Helper()
	if _, err := base64.RawURLEncoding.DecodeString(challenge); err != nil {
		t.Fatalf("challenge %q is not base64url, so a browser cannot use it: %v", challenge, err)
	}
}

// TestStepUpAsksForThePasskeyWhenItIsTheWayToConfirm covers when the step-up page prompts at once.
func TestStepUpAsksForThePasskeyWhenItIsTheWayToConfirm(t *testing.T) {
	f := newOIDCFixture(t)
	ctx := context.Background()
	f.login()
	admin, _ := f.db.UserByUsername(ctx, "admin")
	auto := func(path string) (hasButton, auto bool) {
		_, body := f.page(path)
		return strings.Contains(body, `id="step-up-passkey"`), strings.Contains(body, " data-auto")
	}

	// no passkey: no button, nothing to prompt for
	if b, a := auto("/step-up?require=passkey&next=/"); b || a {
		t.Errorf("without a passkey: button=%v auto=%v", b, a)
	}

	key := newSoftKey(t)
	if err := f.db.CreatePasskeyCredential(ctx, admin.ID, domain.PasskeyCredential{ID: key.id, UserID: admin.ID, Name: "key", PublicKey: key.cose, Algorithm: -7}, ""); err != nil {
		t.Fatal(err)
	}
	for _, require := range []string{"passkey", "mfa", ""} {
		if b, a := auto("/step-up?require=" + require + "&next=/"); !b || !a {
			t.Errorf("passkey is the only method (require=%q): button=%v auto=%v", require, b, a)
		}
	}

	// with an authenticator enrolled the code field comes first, unless a passkey is required
	f.db.SetEncryptionKey(make([]byte, 32))
	secretText, err := f.db.BeginTOTPEnrollment(ctx, admin.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secretText)
	if _, err = f.db.ActivateTOTP(ctx, admin.ID, mfa.Code(secret, time.Now().UTC()), ""); err != nil {
		t.Fatal(err)
	}
	if b, a := auto("/step-up?require=mfa&next=/"); !b || a {
		t.Errorf("authenticator enrolled, mfa: button=%v auto=%v (the code field keeps focus)", b, a)
	}
	if b, a := auto("/step-up?require=passkey&next=/"); !b || !a {
		t.Errorf("authenticator enrolled, passkey required: button=%v auto=%v", b, a)
	}

	// after a wrong code the page comes back with an error: do not prompt again on top of it
	_, page := f.page("/step-up?require=mfa&next=/")
	resp, body := f.postForm("/step-up/totp", url.Values{"csrf": {f.hidden(page, "csrf")}, "code": {"000000"}, "next": {"/"}}, false)
	if resp.StatusCode == http.StatusSeeOther {
		t.Fatal("a wrong code was accepted")
	}
	if !strings.Contains(body, "Invalid authenticator") || strings.Contains(body, " data-auto") {
		t.Errorf("error page must not auto-prompt (auto=%v)", strings.Contains(body, " data-auto"))
	}
}

func credentialIDs(options string) string {
	var parsed struct {
		PublicKey struct {
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if json.Unmarshal([]byte(options), &parsed) != nil {
		return ""
	}
	var ids []string
	for _, c := range parsed.PublicKey.AllowCredentials {
		ids = append(ids, c.ID)
	}
	return strings.Join(ids, ",")
}
