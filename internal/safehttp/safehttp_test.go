package safehttp

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestBlockedAddresses(t *testing.T) {
	cases := []struct {
		addr         string
		allowPrivate bool
		want         bool
	}{
		{"169.254.169.254", true, true}, {"169.254.169.254", false, true}, {"fe80::1", true, true}, {"0.0.0.0", true, true},
		{"::ffff:169.254.169.254", true, true}, {"224.0.0.1", true, true},
		{"10.1.2.3", false, true}, {"192.168.0.5", false, true}, {"172.16.5.5", false, true}, {"100.100.100.200", false, true}, {"fd00:ec2::254", false, true},
		{"10.1.2.3", true, false}, {"fd00:ec2::254", true, true}, {"fd00::1", true, false},
		{"127.0.0.1", false, true}, {"::1", false, true}, {"127.0.0.1", true, false}, {"93.184.216.34", false, false}, {"2606:4700::1111", false, false},
	}
	for _, c := range cases {
		if got := blocked(netip.MustParseAddr(c.addr), c.allowPrivate); got != c.want {
			t.Errorf("blocked(%s, private=%v) = %v, want %v", c.addr, c.allowPrivate, got, c.want)
		}
	}
}

// Z-13: an address that embeds an IPv4 one is judged by the embedded address.
func TestEmbeddedIPv4AddressesAreJudgedByTheirTarget(t *testing.T) {
	for _, c := range []struct {
		addr         string
		allowPrivate bool
		want         bool
	}{
		{"64:ff9b::a00:1", false, true},      // NAT64 of 10.0.0.1
		{"64:ff9b::a9fe:a9fe", true, true},   // NAT64 of 169.254.169.254: never allowed
		{"2002:7f00:1::1", false, true},      // 6to4 of 127.0.0.1
		{"2002:a9fe:a9fe::1", true, true},    // 6to4 of the metadata address
		{"64:ff9b::5db8:d822", false, false}, // NAT64 of a public address
		{"2002:5db8:d822::1", false, false},  // 6to4 of a public address
		{"64:ff9b::a00:1", true, false},      // private egress allowed: the embedded 10.0.0.1 is fine
	} {
		if got := blocked(netip.MustParseAddr(c.addr), c.allowPrivate); got != c.want {
			t.Errorf("blocked(%s, private=%v) = %v, want %v", c.addr, c.allowPrivate, got, c.want)
		}
	}
}

func TestEgressAllowlist(t *testing.T) {
	for _, host := range []string{"169.254.169.254", "::", "224.1.2.3", "fe80::1", "::ffff:169.254.1.1"} {
		if egressAllowed(netip.MustParseAddr(host), true, "") || egressAllowed(netip.MustParseAddr(host), true, "0.0.0.0/0,::/0") {
			t.Error("unsafe destination", host)
		}
	}
	if !egressAllowed(netip.MustParseAddr("::ffff:10.0.0.1"), false, "10.0.0.0/24") {
		t.Error("listed private prefix should be allowed")
	}
	if egressAllowed(netip.MustParseAddr("10.0.1.1"), false, "10.0.0.0/24") {
		t.Error("outside the list")
	}
	if egressAllowed(netip.MustParseAddr("10.0.0.1"), false, "10.0.0.0/8,bad") {
		t.Error("an invalid list must refuse everything")
	}
	if egressAllowed(netip.MustParseAddr("93.184.216.34"), false, "10.0.0.0/8") {
		t.Error("public address outside the list")
	}
}

func TestNoRedirect(t *testing.T) {
	ts := httptest.NewServer(http.RedirectHandler("/other", 302))
	defer ts.Close()
	t.Setenv("NATIVESSO_HTTP_EGRESS_CIDRS", "127.0.0.1/32")
	r, err := New(time.Second).Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 302 {
		t.Fatal(r.Status)
	}
	t.Setenv("NATIVESSO_HTTP_EGRESS_CIDRS", "192.0.2.0/24")
	if _, err = New(time.Second).Get(ts.URL); err == nil {
		t.Fatal("allowed outside CIDR")
	}
}

// Z-14: the connector dialer refuses cloud-metadata addresses but accepts internal ones.
func TestConnectorDialer(t *testing.T) {
	d := ConnectorDialer(time.Second)
	if _, err := d.Dial("tcp", "169.254.169.254:80"); err == nil {
		t.Error("the metadata address was dialed")
	}
	t.Setenv("NATIVESSO_HTTP_EGRESS_CIDRS", "192.0.2.0/24")
	if _, err := ConnectorDialer(time.Second).Dial("tcp", "127.0.0.1:9"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("an address outside the egress list was not refused: %v", err)
	}
}

func TestMetadataAddressesAlwaysBlocked(t *testing.T) {
	for _, a := range []string{"fd00:ec2::254", "100.100.100.200", "168.63.129.16", "192.0.0.192", "fec0::1"} {
		if !blocked(netip.MustParseAddr(a), true) {
			t.Errorf("%s should be blocked with private egress allowed", a)
		}
	}
}
