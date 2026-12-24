package httpserver

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"unicode"

	"nativesso/internal/store"
)

// clientInfo makes the audit trail describe the real caller. When the TCP peer
// is a trusted proxy, the client address is read from X-Forwarded-For, X-Real-IP
// or Forwarded and replaces r.RemoteAddr (so audit, rate limits and session
// records all see it), and the forwarding, request-ID and client-certificate
// headers are attached to the context for Audit to store. Headers from any
// other peer are ignored, since they could be forged.
func clientInfo(trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, port := splitPeer(r.RemoteAddr)
		meta := map[string]string{}
		if ua := clean(r.UserAgent(), 256); ua != "" {
			meta["user_agent"] = ua
		}
		if isTrusted(trusted, peer) {
			r = r.WithContext(context.WithValue(r.Context(), trustedPeerKey{}, true))
			if ip := forwardedClient(trusted, r); ip.IsValid() && ip != peer {
				meta["peer"] = peer.String()
				r.RemoteAddr = net.JoinHostPort(ip.String(), port)
			}
			for key, header := range map[string]string{
				"request_id": "X-Request-Id", "forwarded_host": "X-Forwarded-Host", "forwarded_proto": "X-Forwarded-Proto",
				"client_cert_verify": "X-SSL-Client-Verify", "client_cert_subject": "X-SSL-Client-S-DN",
				"client_cert_issuer": "X-SSL-Client-I-DN", "client_cert_fingerprint": "X-SSL-Client-Fingerprint",
				"client_cert_serial": "X-SSL-Client-Serial",
			} {
				if v := clean(r.Header.Get(header), 256); v != "" {
					meta[key] = v
				}
			}
			if xfcc := clean(r.Header.Get("X-Forwarded-Client-Cert"), 512); xfcc != "" {
				meta["client_cert_xfcc"] = xfcc
			}
		}
		next.ServeHTTP(w, r.WithContext(store.WithRemote(store.WithRequestMeta(r.Context(), meta), r.RemoteAddr)))
	})
}

// trustedPeerKey marks requests whose TCP peer is a configured trusted proxy.
type trustedPeerKey struct{}

func splitPeer(remote string) (netip.Addr, string) {
	host, port, err := net.SplitHostPort(remote)
	if err != nil {
		host, port = remote, "0"
	}
	addr, _ := netip.ParseAddr(host)
	return addr.Unmap(), port
}

func isTrusted(trusted []netip.Prefix, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// forwardedClient returns the nearest address in the proxy chain that is not itself a trusted proxy.
func forwardedClient(trusted []netip.Prefix, r *http.Request) netip.Addr {
	var chain []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		chain = append(chain, strings.Split(v, ",")...)
	}
	if len(chain) == 0 {
		for _, v := range r.Header.Values("Forwarded") {
			for _, element := range strings.Split(v, ",") {
				for _, pair := range strings.Split(element, ";") {
					k, val, ok := strings.Cut(strings.TrimSpace(pair), "=")
					if ok && strings.EqualFold(k, "for") {
						chain = append(chain, strings.Trim(val, `"`))
					}
				}
			}
		}
	}
	if len(chain) == 0 {
		chain = append(chain, r.Header.Get("X-Real-Ip"))
	}
	for i := len(chain) - 1; i >= 0; i-- {
		addr := parseForwardedAddr(chain[i])
		if !addr.IsValid() {
			return netip.Addr{}
		} // a malformed hop: do not guess
		if !isTrusted(trusted, addr) {
			return addr
		}
	}
	return netip.Addr{}
}

func parseForwardedAddr(v string) netip.Addr {
	v = strings.TrimSpace(v)
	if ap, err := netip.ParseAddrPort(v); err == nil {
		return ap.Addr().Unmap()
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	addr, _ := netip.ParseAddr(strings.Trim(v, "[]"))
	return addr.Unmap()
}

func clean(v string, max int) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
	if len(v) > max {
		v = v[:max]
	}
	return v
}
