package safehttp

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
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
		{"10.1.2.3", true, false}, {"fd00:ec2::254", true, false},
		{"127.0.0.1", false, false}, {"93.184.216.34", false, false}, {"2606:4700::1111", false, false},
	}
	for _, c := range cases {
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
