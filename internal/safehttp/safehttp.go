// Package safehttp builds HTTP clients for calling admin-configured URLs. They
// never follow redirects (credentials must not leave the configured host) and
// refuse link-local and unspecified addresses, such as cloud metadata services.
package safehttp

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// AllowPrivateEgress reports whether calls to admin-configured URLs may reach private networks. It is off
// unless NATIVESSO_ALLOW_PRIVATE_EGRESS=true, for deployments whose identity providers or SCIM endpoints
// live on an internal network.
func AllowPrivateEgress() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("NATIVESSO_ALLOW_PRIVATE_EGRESS")))
	return v == "true" || v == "1" || v == "yes"
}

// blocked reports whether a destination address is refused. Link-local (cloud metadata), unspecified and
// multicast addresses are always refused. Private, shared (CGNAT) and unique-local ranges are refused for
// admin-configured URLs unless private egress is allowed; the reverse proxy has to reach internal upstreams.
func blocked(ip netip.Addr, allowPrivate bool) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if allowPrivate {
		return false
	}
	return ip.IsPrivate() || cgnat.Contains(ip)
}

// egressAllowed applies blocked() and then, when NATIVESSO_HTTP_EGRESS_CIDRS holds a comma-separated list of
// prefixes, requires the destination to lie inside one of them. An unparsable list refuses everything. A listed
// prefix may cover private ranges (it is an explicit operator choice), but never link-local, unspecified or
// multicast addresses.
func egressAllowed(ip netip.Addr, allowPrivate bool, policy string) bool {
	if strings.TrimSpace(policy) == "" {
		return !blocked(ip, allowPrivate)
	}
	if blocked(ip, true) {
		return false
	}
	ip = ip.Unmap().WithZone("")
	allowed := false
	for _, item := range strings.Split(policy, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			return false
		}
		if prefix.Contains(ip) {
			allowed = true
		}
	}
	return allowed
}

func dialer(allowPrivate bool) *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		addr, perr := netip.ParseAddr(host)
		if perr != nil {
			return fmt.Errorf("refusing to connect to %q", host)
		}
		if !egressAllowed(addr, allowPrivate || AllowPrivateEgress(), os.Getenv("NATIVESSO_HTTP_EGRESS_CIDRS")) {
			return fmt.Errorf("refusing to connect to %s", addr)
		}
		return nil
	}}
}

// New returns a client with the given overall timeout for URLs an administrator configured (identity
// providers, SCIM endpoints, webhooks, signing services).
func New(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DialContext: dialer(false).DialContext},
	}
}

// CheckURL requires an absolute HTTPS URL without credentials; plain HTTP is
// accepted only for loopback hosts, for development.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%q is not an absolute URL without credentials", raw)
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return fmt.Errorf("%q must use HTTPS (HTTP only for loopback)", raw)
	}
	return nil
}

// Transport returns the guarded transport for callers that need a RoundTripper,
// such as a reverse proxy.
func Transport() http.RoundTripper {
	// A reverse proxy exists to reach internal applications, so private ranges are allowed; metadata addresses are not.
	// There are no total timeouts (streams and uploads), but a silent upstream is cut off.
	return &http.Transport{DialContext: dialer(true).DialContext, ResponseHeaderTimeout: 5 * time.Minute, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: 16}
}
