package store

import (
	"context"
	"net/netip"
	"net/url"
	"strings"

	"nativesso/internal/safehttp"
)

// PrivateEgressTargets lists configured outbound destinations (webhook rules, SCIM sources, social identity providers,
// external CA signing services) whose host is localhost or a private, loopback or shared address. Calls to them are
// refused unless NATIVESSO_ALLOW_PRIVATE_EGRESS is true, so the server logs them at startup instead of letting the
// first delivery or sign-in fail with a bare "refusing to connect".
func (s *Store) PrivateEgressTargets(ctx context.Context) []string {
	var found []string
	check := func(kind, name, raw string) {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Hostname() == "" {
			return
		}
		host := strings.ToLower(u.Hostname())
		private := host == "localhost" || strings.HasSuffix(host, ".localhost")
		if addr, perr := netip.ParseAddr(host); perr == nil {
			private = safehttp.RefusedWithoutPrivateEgress(addr)
		}
		if private {
			found = append(found, kind+" "+name+" ("+u.Scheme+"://"+u.Host+")")
		}
	}
	collect := func(query, kind string, targetColumn int, open func(id, value string) string) {
		rows, err := s.db.QueryContext(ctx, query)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id, name, value string
			if rows.Scan(&id, &name, &value) != nil {
				continue
			}
			if open != nil {
				value = open(id, value)
			}
			check(kind, name, value)
		}
	}
	collect(`SELECT id,name,base_url FROM scim_sources WHERE active=true`, "SCIM source", 2, nil)
	collect(`SELECT app_kind||':'||app_id,app_kind||':'||app_id,base_url FROM app_scim_targets WHERE enabled=true`, "application SCIM target", 2, nil)
	collect(`SELECT id,name,issuer FROM social_sources WHERE active=true`, "social source", 2, nil)
	collect(`SELECT ca_id,ca_id,url FROM pki_ca_external`, "CA signing service", 2, nil)
	collect(`SELECT id,name,target FROM notification_rules WHERE active=true AND channel='webhook'`, "webhook rule", 2, func(id, v string) string { return s.openTarget("Webhook rule target:"+id, v) })
	return found
}
