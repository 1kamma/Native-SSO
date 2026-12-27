package ratelimit

import (
	"fmt"
	"testing"
)

func TestLimiterRefusesBurstAndKeepsKeysBounded(t *testing.T) {
	l := NewWithMax(100)
	for i := 0; i < 3; i++ {
		if !l.Allow("a", 3, 0) {
			t.Fatalf("request %d refused inside the burst", i)
		}
	}
	if l.Allow("a", 3, 0) {
		t.Fatal("request beyond the burst was allowed")
	}
	if !l.Allow("b", 3, 0) {
		t.Fatal("another key shares the bucket")
	}
	for i := 0; i < 1000; i++ {
		l.Allow(fmt.Sprint("k", i), 1, 0)
	}
	if l.Len() > 100 {
		t.Fatalf("limiter grew to %d keys", l.Len())
	}
}

// A-10: filling the table must not reset everyone's limits at once.
func TestEvictionDoesNotForgetEveryone(t *testing.T) {
	l := NewWithMax(50)
	l.Allow("victim", 1, 0)
	if l.Allow("victim", 1, 0) {
		t.Fatal("second request should be refused")
	}
	for i := 0; i < 20; i++ { // fewer than the table size: no eviction yet
		l.Allow(fmt.Sprint("x", i), 1, 0)
	}
	for i := 20; i < 60; i++ { // overflow: evicts a tenth, not everything
		l.Allow(fmt.Sprint("x", i), 1, 0)
	}
	if l.Len() < 40 {
		t.Fatalf("eviction dropped too much: %d keys left", l.Len())
	}
}

func TestCoarseKey(t *testing.T) {
	if CoarseKey("[2001:db8:1:2::1]:5") != CoarseKey("[2001:db8:1:9::1]:5") {
		t.Error("two /64s in one /48 must share a coarse key")
	}
	if CoarseKey("[2001:db8:1::1]:5") == CoarseKey("[2001:db8:2::1]:5") {
		t.Error("different /48s must not share a coarse key")
	}
	if CoarseKey("192.0.2.7:99") != "" {
		t.Error("IPv4 has no coarse key")
	}
}

func TestClientKey(t *testing.T) {
	if ClientKey("[2001:db8:1:2:aaaa::1]:5") != ClientKey("[2001:db8:1:2:bbbb::9]:6") {
		t.Error("one /64 must be one client")
	}
	if ClientKey("[2001:db8:1:3::1]:5") == ClientKey("[2001:db8:1:2::1]:5") {
		t.Error("different /64s must differ")
	}
	if ClientKey("192.0.2.7:99") != "192.0.2.7" || ClientKey("192.0.2.7") != "192.0.2.7" {
		t.Error("IPv4 is keyed by address")
	}
}
