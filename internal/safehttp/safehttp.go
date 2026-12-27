// Package safehttp builds HTTP clients for calling admin-configured URLs. They
// never follow redirects (credentials must not leave the configured host) and
// refuse link-local, unspecified, multicast, loopback and (unless allowed) private
// addresses, such as cloud metadata services.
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
	// An IPv6 address that embeds an IPv4 one (NAT64 64:ff9b::/96, 6to4 2002::/16) reaches whatever the embedded
	// address is: judge it by that address, so "64:ff9b::a00:1" cannot stand in for 10.0.0.1 or 169.254.169.254.
	if embedded, ok := embeddedIPv4(ip); ok {
		return blocked(embedded, allowPrivate)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if metadataAddrs[ip] || siteLocal.Contains(ip) {
		return true
	}
	if allowPrivate {
		return false
	}
	// Loopback is private too: webhooks, identity providers, SCIM sources and signing services must not be a way to
	// reach services bound to localhost (databases, admin consoles, the NativeSSO listener itself).
	return ip.IsPrivate() || ip.IsLoopback() || cgnat.Contains(ip)
}

// RefusedWithoutPrivateEgress reports whether a call to addr is refused when NATIVESSO_ALLOW_PRIVATE_EGRESS is not set:
// loopback, private and shared addresses, those the filter never allows, and IPv6 forms that embed one of them.
func RefusedWithoutPrivateEgress(addr netip.Addr) bool { return blocked(addr, false) }

// metadataAddrs are cloud metadata endpoints outside the link-local ranges. They are refused even when private
// egress is allowed.
var metadataAddrs = map[netip.Addr]bool{
	netip.MustParseAddr("fd00:ec2::254"):   true, // AWS IMDS over IPv6
	netip.MustParseAddr("100.100.100.200"): true, // Alibaba
	netip.MustParseAddr("168.63.129.16"):   true, // Azure WireServer
	netip.MustParseAddr("192.0.0.192"):     true, // Oracle
}

var siteLocal = netip.MustParsePrefix("fec0::/10")

var (
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
	sixTo4 = netip.MustParsePrefix("2002::/16")
)

// embeddedIPv4 extracts the IPv4 address carried by a NAT64 or 6to4 address.
func embeddedIPv4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() {
		return netip.Addr{}, false
	}
	b := ip.As16()
	switch {
	case nat64.Contains(ip):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixTo4.Contains(ip):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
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

// ConnectorDialer is the dialer for the non-HTTP connectors an administrator configures (LDAP and RADIUS sources,
// SMTP, the directory used by the key server). Private and loopback addresses are normal for them (an internal
// directory is the usual case), so only link-local (cloud metadata), unspecified and multicast addresses are
// refused; when NATIVESSO_HTTP_EGRESS_CIDRS is set the destination must also lie inside it. Without this they dialed
// anywhere, and their "test connection" actions worked as a port scanner for whoever could edit a source.
func ConnectorDialer(timeout time.Duration) *net.Dialer {
	d := dialer(true)
	d.Timeout = timeout
	return d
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
