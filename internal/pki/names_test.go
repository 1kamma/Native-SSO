package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/url"
	"testing"
)

func csrWith(cn string, dns []string, ips []string, emails []string, uris []string) *x509.CertificateRequest {
	c := &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns, EmailAddresses: emails}
	for _, ip := range ips {
		c.IPAddresses = append(c.IPAddresses, net.ParseIP(ip))
	}
	for _, u := range uris {
		parsed, _ := url.Parse(u)
		c.URIs = append(c.URIs, parsed)
	}
	return c
}

// C-3: a profile's name rules decide which names it may issue; no rules means no limit.
func TestProfileNameRules(t *testing.T) {
	web := []string{"dns:example.com", "dns:.internal.test"}
	for _, c := range []struct {
		name  string
		rules []string
		csr   *x509.CertificateRequest
		ok    bool
	}{
		{"no rules, anything", nil, csrWith("whatever", []string{"login.bank.example"}, nil, nil, nil), true},
		{"the apex", web, csrWith("", []string{"example.com"}, nil, nil, nil), true},
		{"a subdomain", web, csrWith("www.example.com", []string{"www.example.com", "a.b.example.com"}, nil, nil, nil), true},
		{"a look-alike", web, csrWith("", []string{"badexample.com"}, nil, nil, nil), false},
		{"another domain", web, csrWith("", []string{"login.corp.other.org"}, nil, nil, nil), false},
		{"a suffix trick", web, csrWith("", []string{"example.com.evil.org"}, nil, nil, nil), false},
		{"a wildcard inside the subtree", web, csrWith("", []string{"*.example.com"}, nil, nil, nil), true},
		{"a wildcard wider than the rule", []string{"dns:www.example.com"}, csrWith("", []string{"*.example.com"}, nil, nil, nil), false},
		{"a wildcard of everything", web, csrWith("", []string{"*.com"}, nil, nil, nil), false},
		{"a wildcard in the middle", web, csrWith("", []string{"a.*.example.com"}, nil, nil, nil), false},
		{"subdomains only: the apex is out", web, csrWith("", []string{"internal.test"}, nil, nil, nil), false},
		{"subdomains only: below is in", web, csrWith("", []string{"db.internal.test"}, nil, nil, nil), true},
		{"a kind with no rule", web, csrWith("", nil, nil, []string{"a@example.com"}, nil), false},
		{"an address in a network", []string{"ip:10.0.0.0/8", "cn:*"}, csrWith("host", nil, []string{"10.1.2.3"}, nil, nil), true},
		{"an address outside it", []string{"ip:10.0.0.0/8", "cn:*"}, csrWith("host", nil, []string{"192.0.2.1"}, nil, nil), false},
		{"an email at the domain", []string{"email:example.com", "cn:*"}, csrWith("Alice", nil, nil, []string{"alice@Example.com"}, nil), true},
		{"an email elsewhere", []string{"email:example.com", "cn:*"}, csrWith("Alice", nil, nil, []string{"alice@example.com.evil.org"}, nil), false},
		{"one exact address", []string{"email:ceo@example.com", "cn:*"}, csrWith("", nil, nil, []string{"cto@example.com"}, nil), false},
		{"a URI host", []string{"uri:app.example.com"}, csrWith("", nil, nil, nil, []string{"https://app.example.com/id"}), true},
		{"a URI host that is not covered", []string{"uri:app.example.com"}, csrWith("", nil, nil, nil, []string{"https://evil.example.org/id"}), false},
		{"a common name outside the rules", web, csrWith("login.corp.other.org", []string{"example.com"}, nil, nil, nil), false},
		{"any common name with cn:*", []string{"dns:example.com", "cn:*"}, csrWith("Not A Host", []string{"example.com"}, nil, nil, nil), true},
	} {
		err := checkNames(c.rules, c.csr)
		if (err == nil) != c.ok {
			t.Errorf("%s: allowed=%v, error=%v", c.name, err == nil, err)
		}
	}
}

func TestNameRuleSyntax(t *testing.T) {
	for _, good := range [][]string{nil, {"dns:example.com"}, {"dns:.example.com", "ip:2001:db8::/32", "email:a@example.com", "uri:app.example.com", "cn:*", " DNS: Example.com "}} {
		if err := ValidateNameRules(good); err != nil {
			t.Errorf("%v refused: %v", good, err)
		}
	}
	for _, bad := range []string{"example.com", "dns:", "dns:*.example.com", "dns:a b", "ip:10.0.0.0", "ip:nonsense", "mac:aa:bb", "email:a@b@c", "uri:https://x"} {
		if err := ValidateNameRules([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
