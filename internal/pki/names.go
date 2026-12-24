package pki

import (
	"crypto/x509"
	"fmt"
	"net"
	"strings"
)

// Name rules limit what a profile may issue. Without them a profile accepts any name of an allowed type from the
// requester, and the only control is the approver reading a summary line. Each rule is "kind:value":
//
//	dns:example.com      example.com and every name under it (a leading dot, ".example.com", means subdomains only)
//	email:example.com    addresses at that domain (or at its subdomains with a leading dot); "email:a@example.com" is one address
//	ip:10.0.0.0/8        addresses in that network
//	uri:app.example.com  URIs whose host is that name or under it
//	cn:*                 any common name; "cn:example.com" limits it like dns (a common name that matches a dns rule is also fine)
//
// With rules set, every name in a request must be covered by a rule of its own kind, and the common name, if any, by a dns
// or cn rule. A profile with no rules is unrestricted, as before. A wildcard name (*.example.com) is accepted only when the
// whole subtree it stands for is allowed.
type nameRule struct {
	kind, value string
	network     *net.IPNet
}

// ValidateNameRules checks the syntax of a profile's name rules.
func ValidateNameRules(rules []string) error {
	_, err := parseNameRules(rules)
	return err
}

func parseNameRules(rules []string) ([]nameRule, error) {
	var out []nameRule
	for _, raw := range rules {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		kind, value, ok := strings.Cut(raw, ":")
		value = strings.ToLower(strings.TrimSpace(value))
		if !ok || value == "" {
			return nil, fmt.Errorf("name rule %q must look like dns:example.com", raw)
		}
		rule := nameRule{kind: strings.ToLower(strings.TrimSpace(kind)), value: value}
		switch rule.kind {
		case "dns", "uri":
			if strings.ContainsAny(value, " */@:") {
				return nil, fmt.Errorf("name rule %q: use a domain such as example.com (or .example.com for subdomains only)", raw)
			}
		case "email":
			if strings.ContainsAny(value, " */:") || strings.Count(value, "@") > 1 {
				return nil, fmt.Errorf("name rule %q: use a domain or one address", raw)
			}
		case "cn":
			if value != "*" && strings.ContainsAny(value, " */@:") {
				return nil, fmt.Errorf("name rule %q: use * or a domain", raw)
			}
		case "ip":
			_, network, err := net.ParseCIDR(value)
			if err != nil {
				return nil, fmt.Errorf("name rule %q: use a network such as 10.0.0.0/8", raw)
			}
			rule.network = network
		default:
			return nil, fmt.Errorf("name rule %q: the kind must be dns, email, ip, uri or cn", raw)
		}
		out = append(out, rule)
	}
	return out, nil
}

// domainWithin reports whether name is rule itself or under it ("example.com" covers example.com and a.b.example.com);
// a rule that starts with a dot covers only names under it.
func domainWithin(rule, name string) bool {
	rule, name = strings.ToLower(rule), strings.ToLower(strings.TrimSuffix(name, "."))
	if strings.HasPrefix(rule, ".") {
		return strings.HasSuffix(name, rule) && len(name) > len(rule)
	}
	return name == rule || strings.HasSuffix(name, "."+rule)
}

// dnsCovered reports whether a rule covers a DNS name, which may be a wildcard standing for a whole subtree.
func dnsCovered(rule, name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if base, wildcard := strings.CutPrefix(name, "*."); wildcard {
		if strings.Contains(base, "*") || base == "" {
			return false
		}
		// every name the wildcard can stand for is "<label>."+base, so the rule must cover all of those
		suffix := "." + base
		ruleDot := strings.TrimPrefix(strings.ToLower(rule), ".")
		return strings.HasSuffix(suffix, "."+ruleDot)
	}
	return !strings.Contains(name, "*") && domainWithin(rule, name)
}

func (rules ruleSet) any(kind string, ok func(nameRule) bool) bool {
	for _, r := range rules {
		if r.kind == kind && ok(r) {
			return true
		}
	}
	return false
}

type ruleSet []nameRule

// checkNames applies a profile's name rules to a request. No rules means no restriction.
func checkNames(rules []string, csr *x509.CertificateRequest) error {
	parsed, err := parseNameRules(rules)
	if err != nil {
		return err
	}
	if len(parsed) == 0 {
		return nil
	}
	set := ruleSet(parsed)
	for _, name := range csr.DNSNames {
		if !set.any("dns", func(r nameRule) bool { return dnsCovered(r.value, name) }) {
			return fmt.Errorf("the DNS name %q is not allowed by this profile", name)
		}
	}
	for _, ip := range csr.IPAddresses {
		if !set.any("ip", func(r nameRule) bool { return r.network.Contains(ip) }) {
			return fmt.Errorf("the address %s is not allowed by this profile", ip)
		}
	}
	for _, address := range csr.EmailAddresses {
		lower := strings.ToLower(address)
		_, domain, _ := strings.Cut(lower, "@")
		if !set.any("email", func(r nameRule) bool {
			if strings.Contains(r.value, "@") {
				return r.value == lower
			}
			return domain != "" && domainWithin(r.value, domain)
		}) {
			return fmt.Errorf("the email address %q is not allowed by this profile", address)
		}
	}
	for _, u := range csr.URIs {
		host := strings.ToLower(u.Hostname())
		if !set.any("uri", func(r nameRule) bool { return host != "" && domainWithin(r.value, host) }) {
			return fmt.Errorf("the URI %q is not allowed by this profile", u.String())
		}
	}
	if cn := csr.Subject.CommonName; cn != "" {
		if !set.any("cn", func(r nameRule) bool { return r.value == "*" || dnsCovered(r.value, cn) }) && !set.any("dns", func(r nameRule) bool { return dnsCovered(r.value, cn) }) {
			return fmt.Errorf("the common name %q is not allowed by this profile", cn)
		}
	}
	return nil
}
