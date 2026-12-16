// Package safehttp builds HTTP clients for calling admin-configured URLs. They
// never follow redirects (credentials must not leave the configured host) and
// refuse link-local and unspecified addresses, such as cloud metadata services.
package safehttp

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"time"
)

// New returns a client with the given overall timeout.
func New(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil { return err }
			if ip := net.ParseIP(host); ip != nil && (ip.IsLinkLocalUnicast() || ip.IsUnspecified()) { return fmt.Errorf("refusing to connect to %s", ip) }
			return nil
		}}).DialContext},
	}
}

// CheckURL requires an absolute HTTPS URL without credentials; plain HTTP is
// accepted only for loopback hosts, for development.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" { return fmt.Errorf("%q is not an absolute URL without credentials", raw) }
	host := u.Hostname()
	ip := net.ParseIP(host)
	loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) { return fmt.Errorf("%q must use HTTPS (HTTP only for loopback)", raw) }
	return nil
}

// Transport returns the guarded transport for callers that need a RoundTripper,
// such as a reverse proxy.
func Transport() http.RoundTripper { return New(0).Transport }
