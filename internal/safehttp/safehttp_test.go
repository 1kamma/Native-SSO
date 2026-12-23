package safehttp

import (
	"net/netip"
	"testing"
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
		if got := blocked(netip.MustParseAddr(c.addr), c.allowPrivate); got != c.want { t.Errorf("blocked(%s, private=%v) = %v, want %v", c.addr, c.allowPrivate, got, c.want) }
	}
}
