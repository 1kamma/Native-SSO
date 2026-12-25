package httpserver

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// A-7: cookies planted from a sibling subdomain.
//
// Applications behind forward-auth usually run on sibling subdomains of the identity provider. Script on one of
// them (or a hostile app) can set cookies for the parent domain, so a browser would present an attacker's
// nativesso_session or nativesso_*_csrf to this server: login CSRF, or fixing a victim into the attacker's session.
//
// Two defences, both transparent to the handlers:
//
//  1. Over HTTPS, every cookie this server sets for the whole site is sent as "__Host-<name>". Browsers refuse to
//     let any other host (or a Domain attribute) set a cookie with that prefix, and the server ignores the
//     unprefixed names, which only an attacker could have planted. The prefix is added to Set-Cookie headers and
//     stripped from request cookies here, so no call site changes.
//  2. Anonymous double-submit tokens carry an HMAC, so even without the prefix (plain HTTP in development) a
//     planted cookie is not a token the server would accept.

// hostPrefix is added to site-wide cookies over HTTPS.
const hostPrefix = "__Host-"

// unprefixedCookie names cookies that stay as they are: the idle hint is read by script, and the SAML state
// cookie is scoped to a path (the __Host- prefix requires Path=/).
func unprefixedCookie(name string) bool {
	return name == "nativesso_idle_hint" || name == "nativesso_saml_state"
}

// quarantinePrefix is put in front of an unprefixed outpost cookie that arrived over an HTTPS identity provider. Such a
// cookie is normal for an application served over plain HTTP (it cannot be Secure, so it cannot carry __Host-), and
// planted by a sibling subdomain for any other application. The request middleware cannot tell which, so it passes the
// cookie on under this name and the outpost handlers read it only for an application whose address is http://
// (outpostCookieValue). For an https application it is ignored, as every other unprefixed cookie is.
const quarantinePrefix = "unsafe_"

func isOutpostCookie(name string) bool {
	return name == "nativesso_outpost" || name == "nativesso_outpost_state"
}

func protectedCookie(name string) bool {
	return strings.HasPrefix(name, "nativesso_") && !unprefixedCookie(name)
}

// hostCookies applies the __Host- prefix. It does nothing when the issuer is not HTTPS (the prefix requires Secure).
func hostCookies(issuer string, next http.Handler) http.Handler {
	if !strings.HasPrefix(issuer, "https://") {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Cookie")) > 0 {
			var kept []string
			for _, c := range r.Cookies() {
				switch {
				case strings.HasPrefix(c.Name, hostPrefix+"nativesso_"):
					c.Name = strings.TrimPrefix(c.Name, hostPrefix)
					kept = append(kept, c.Name+"="+c.Value)
				case isOutpostCookie(c.Name):
					kept = append(kept, quarantinePrefix+c.Name+"="+c.Value)
				case protectedCookie(c.Name):
					// An unprefixed session or CSRF cookie can only have been planted: ignore it.
				default:
					kept = append(kept, c.Name+"="+c.Value)
				}
			}
			r.Header.Del("Cookie")
			if len(kept) > 0 {
				r.Header.Set("Cookie", strings.Join(kept, "; "))
			}
		}
		next.ServeHTTP(&prefixWriter{ResponseWriter: w}, r)
	})
}

// prefixWriter renames protected cookies in Set-Cookie headers just before the headers are sent.
type prefixWriter struct {
	http.ResponseWriter
	done bool
}

func (p *prefixWriter) rewrite() {
	if p.done {
		return
	}
	p.done = true
	header := p.ResponseWriter.Header()
	cookies := header.Values("Set-Cookie")
	if len(cookies) == 0 {
		return
	}
	out := make([]string, 0, len(cookies))
	for _, line := range cookies {
		name, _, _ := strings.Cut(line, "=")
		// The prefix needs Secure and Path=/ and no Domain; anything else is left as it is.
		if protectedCookie(name) && hostPrefixAllowed(line) {
			line = hostPrefix + line
		}
		out = append(out, line)
	}
	header.Del("Set-Cookie")
	for _, line := range out {
		header.Add("Set-Cookie", line)
	}
}

// hostPrefixAllowed reports whether a Set-Cookie line meets the __Host- rules: Secure, Path=/ exactly, no Domain.
func hostPrefixAllowed(line string) bool {
	secure, path := false, false
	for _, attribute := range strings.Split(line, ";")[1:] {
		attribute = strings.TrimSpace(attribute)
		switch {
		case strings.EqualFold(attribute, "Secure"):
			secure = true
		case attribute == "Path=/":
			path = true
		case strings.HasPrefix(strings.ToLower(attribute), "domain="):
			return false
		}
	}
	return secure && path
}

func (p *prefixWriter) WriteHeader(status int) { p.rewrite(); p.ResponseWriter.WriteHeader(status) }
func (p *prefixWriter) Write(b []byte) (int, error) {
	p.rewrite()
	return p.ResponseWriter.Write(b)
}
func (p *prefixWriter) Flush() {
	p.rewrite()
	if f, ok := p.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (p *prefixWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// ---- signed anonymous CSRF tokens ----

var csrfKey atomic.Pointer[[]byte]

// setCSRFKey derives the token-signing key from the configured encryption key, so every node of a cluster
// accepts the others' tokens. Without one (development) a random per-process key is used.
func setCSRFKey(encryptionKey []byte) {
	if len(encryptionKey) == 0 && csrfKey.Load() != nil {
		return
	}
	var key []byte
	if len(encryptionKey) > 0 {
		sum := sha256.Sum256(append([]byte("nativesso-anonymous-csrf:v1:"), encryptionKey...))
		key = sum[:]
	} else {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	csrfKey.Store(&key)
}

func csrfMAC(random []byte) string {
	key := csrfKey.Load()
	if key == nil {
		setCSRFKey(nil)
		key = csrfKey.Load()
	}
	mac := hmac.New(sha256.New, *key)
	mac.Write([]byte("csrf:")) // a purpose label, so a MAC made for another purpose (the decoy credential ID) never verifies
	mac.Write(random)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// newSignedToken returns a random token followed by its MAC: "random.mac".
func newSignedToken() (string, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(random) + "." + csrfMAC(random), nil
}

// validSignedToken reports whether value is a token this server issued.
func validSignedToken(value string) bool {
	random, mac, ok := strings.Cut(value, ".")
	if !ok {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(random)
	return err == nil && len(raw) == 32 && hmac.Equal([]byte(mac), []byte(csrfMAC(raw)))
}

// decoyCredentialIDs are the credential IDs offered for a name that has no passkeys: stable per name (so repeated
// requests do not reveal they are fake) and unguessable without the server key. Their number (one to three) and
// lengths (16 to 64 bytes) vary per name like those of real authenticators, so the list does not tell accounts
// with passkeys apart from the rest.
func decoyCredentialIDs(username string) []string {
	key := csrfKey.Load()
	if key == nil {
		setCSRFKey(nil)
		key = csrfKey.Load()
	}
	name := strings.ToLower(strings.TrimSpace(username))
	derive := func(label string) []byte {
		mac := hmac.New(sha256.New, *key)
		mac.Write([]byte("decoy-credential:" + label + ":" + name))
		return mac.Sum(nil)
	}
	shape := derive("shape")
	lengths := []int{16, 20, 32, 32, 48, 64}
	count := 1 + int(shape[0])%3
	ids := make([]string, 0, count)
	for i := 0; i < count; i++ {
		size := lengths[int(shape[1+i])%len(lengths)]
		raw := append(derive("id0"+string(rune('a'+i))), derive("id1"+string(rune('a'+i)))...)
		ids = append(ids, base64.RawURLEncoding.EncodeToString(raw[:size]))
	}
	return ids
}

// ---- SAML sign-in return marker ----

// samlStartCookie carries "this browser began this request at this time" across the sign-in page. It is signed (so it
// cannot be forged or moved to another request) and stateless (so it works across nodes and has nothing to prune).
const samlStartCookie = "nativesso_saml_start"

func samlStartMAC(sp, id string, at int64) string {
	key := csrfKey.Load()
	if key == nil {
		setCSRFKey(nil)
		key = csrfKey.Load()
	}
	mac := hmac.New(sha256.New, *key)
	fmt.Fprintf(mac, "saml-start\x00%s\x00%s\x00%d", sp, id, at)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// newSAMLStartToken returns "unix.mac" for a request first accepted at the given time.
func newSAMLStartToken(sp, id string, at time.Time) string {
	return strconv.FormatInt(at.Unix(), 10) + "." + samlStartMAC(sp, id, at.Unix())
}

// validSAMLStartToken reports whether token was issued for exactly this request, within window of now.
func validSAMLStartToken(token, sp, id string, now time.Time, window time.Duration) bool {
	unix, mac, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	at, err := strconv.ParseInt(unix, 10, 64)
	if err != nil || !hmac.Equal([]byte(mac), []byte(samlStartMAC(sp, id, at))) {
		return false
	}
	age := now.Sub(time.Unix(at, 0))
	return age >= -time.Minute && age <= window
}
