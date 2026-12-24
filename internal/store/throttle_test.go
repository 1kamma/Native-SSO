package store

import (
	"context"
	"fmt"
	"testing"

	"nativesso/internal/clientaddr"
)

// M-2: LDAP and RADIUS failures were recorded with ip='service' and never counted toward the
// per-address limits. They now carry the real address and have their own budget.
func TestServiceFailuresAreCountedPerAddressAndDoNotLockTheWebSignIn(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "service-throttle")
	attacker := clientaddr.With(ctx, "198.51.100.9:4000")
	for i := 0; i < maxFailuresPerPair; i++ {
		if _, err := database.Authenticate(attacker, "admin", fmt.Sprint("wrong guess number ", i)); err == nil {
			t.Fatal("a wrong password was accepted")
		}
	}
	// the sixth guess from that address is refused even with the right password
	if _, err := database.Authenticate(attacker, "admin", "correct horse battery staple"); err == nil {
		t.Fatal("the per-address limit did not apply to service logins")
	}
	// the real address is recorded, not the literal 'service'
	var n int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM login_attempts WHERE ip='svc:198.51.100.9'`).Scan(&n); err != nil || n != maxFailuresPerPair {
		t.Fatalf("recorded failures: %d %v", n, err)
	}
	// the owner from elsewhere can still bind, and the web sign-in is not locked by service failures
	if _, err := database.Authenticate(clientaddr.With(ctx, "203.0.113.5:1"), "admin", "correct horse battery staple"); err != nil {
		t.Fatalf("another address was locked out: %v", err)
	}
	if wait, err := database.LoginBlocked(ctx, "admin", "203.0.113.5:1"); err != nil || wait > 0 {
		t.Fatalf("service failures locked the web sign-in: %v %v", wait, err)
	}
	// 20 service failures for the name from many addresses lock the service channel, not the web one
	for i := 0; i < maxFailuresPerUser; i++ {
		database.recordServiceFailure(ctx, "admin", fmt.Sprintf("192.0.2.%d:1", i+1))
	}
	if wait, _ := database.LoginBlocked(ctx, "admin", "203.0.113.77:1"); wait > 0 {
		t.Fatal("a service flood locked the web sign-in of an unfamiliar network")
	}
}

// A-6: sending failures for a known name must not lock the owner out from the networks they use.
func TestPerUserLockDoesNotApplyToAKnownNetwork(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "known-network")
	admin, _ := database.UserByUsername(ctx, "admin")
	if err := database.RecordLoginSuccess(ctx, admin.ID, "admin", "", "192.0.2.10:1", false); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxFailuresPerUser+5; i++ { // an attacker spreads failures over many addresses
		if err := database.RecordLoginFailure(ctx, "admin", fmt.Sprintf("198.51.%d.%d:1", i/200, i%200+1)); err != nil {
			t.Fatal(err)
		}
	}
	if wait, _ := database.LoginBlocked(ctx, "admin", "192.0.2.10:1"); wait > 0 {
		t.Error("the owner was locked out of a network they have used")
	}
	if wait, _ := database.LoginBlocked(ctx, "admin", "203.0.113.200:1"); wait <= 0 {
		t.Error("an unfamiliar network was not subject to the per-user limit")
	}
	var audited int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE event_type='auth.account_under_attack'`).Scan(&audited); err != nil || audited != 1 {
		t.Errorf("the attack was audited %d times, want once: %v", audited, err)
	}
}

// A-10: one IPv6 /64 is one client.
func TestIPv6AddressesOfOneSubnetShareTheLimits(t *testing.T) {
	ctx := context.Background()
	database := openTestStore(t, "ipv6-throttle")
	for i := 0; i < maxFailuresPerIP; i++ {
		_ = database.RecordLoginFailure(ctx, fmt.Sprint("victim", i), fmt.Sprintf("[2001:db8:1:2:%x::1]:1", i+1))
	}
	if wait, _ := database.LoginBlocked(ctx, "anyone", "[2001:db8:1:2:ffff::9]:1"); wait <= 0 {
		t.Error("addresses of one /64 escaped the per-address limit")
	}
	if wait, _ := database.LoginBlocked(ctx, "anyone", "[2001:db8:9:9::1]:1"); wait > 0 {
		t.Error("an unrelated network was limited")
	}
}
