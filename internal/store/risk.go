package store

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// Login risk controls. They apply to password sign-in on the web interface.
const (
	riskWindow          = 15 * time.Minute
	maxFailuresPerPair  = 5  // one username from one address
	maxFailuresPerUser  = 20 // one username from anywhere (stops distributed guessing)
	maxFailuresPerIP    = 40 // one address across usernames (stops spraying)
	newLocationLookback = 90 * 24 * time.Hour
)

// networkKey groups addresses: an IPv4 /24 or an IPv6 /48, so a roaming mobile
// address does not look like a new location every time.
func networkKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil { return ip }
	if v4 := parsed.To4(); v4 != nil { return v4.Mask(net.CIDRMask(24, 32)).String() + "/24" }
	return parsed.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

func hostOf(remote string) string {
	if h, _, err := net.SplitHostPort(remote); err == nil { return h }
	return remote
}

// LoginBlocked reports whether a sign-in attempt must be refused because of too
// many recent failures, and for how long. Failures stop counting once the
// account has a successful sign-in from the same address.
func (s *Store) LoginBlocked(ctx context.Context, username, remote string) (time.Duration, error) {
	username, ip := strings.ToLower(strings.TrimSpace(username)), hostOf(remote)
	since := time.Now().UTC().Add(-riskWindow)
	check := func(where string, limit int, args ...any) (time.Duration, error) {
		rows, err := s.db.QueryContext(ctx, s.query(`SELECT occurred_at FROM login_attempts WHERE success=false AND occurred_at>$1 AND `+where+` ORDER BY occurred_at DESC LIMIT `+fmt.Sprint(limit)), append([]any{since}, args...)...)
		if err != nil { return 0, err }
		defer rows.Close()
		var times []time.Time
		for rows.Next() { var t time.Time; if err = rows.Scan(&t); err != nil { return 0, err }; times = append(times, t) }
		if len(times) < limit { return 0, nil }
		return time.Until(times[limit-1].Add(riskWindow)), nil // free again when the limit-th newest failure ages out
	}
	var longest time.Duration
	for _, c := range []struct{ where string; limit int; args []any }{
		{`username=$2 AND ip=$3 AND NOT EXISTS (SELECT 1 FROM login_attempts s WHERE s.success=true AND s.username=login_attempts.username AND s.ip=login_attempts.ip AND s.occurred_at>login_attempts.occurred_at)`, maxFailuresPerPair, []any{username, ip}},
		{`username=$2`, maxFailuresPerUser, []any{username}},
		{`ip=$2`, maxFailuresPerIP, []any{ip}},
	} {
		d, err := check(c.where, c.limit, c.args...)
		if err != nil { return 0, err }
		if d > longest { longest = d }
	}
	return longest, nil
}

// RecordLoginFailure notes a failed password sign-in.
func (s *Store) RecordLoginFailure(ctx context.Context, username, remote string) error {
	_, err := s.db.ExecContext(ctx, s.query(`INSERT INTO login_attempts(username,ip,success,occurred_at) VALUES($1,$2,false,$3)`), strings.ToLower(strings.TrimSpace(username)), hostOf(remote), time.Now().UTC())
	return err
}

// RecordLoginSuccess notes a successful sign-in. When the account has signed in
// before but never from this network, it is audited and, if notify is set and
// the account has an email address, the user is told by email.
func (s *Store) RecordLoginSuccess(ctx context.Context, userID, username, email, remote string, notify bool) error {
	ip := hostOf(remote)
	key := networkKey(ip)
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT ip FROM login_attempts WHERE user_id=$1 AND success=true AND occurred_at>$2`), userID, time.Now().UTC().Add(-newLocationLookback))
	if err != nil { return err }
	known, seenAny := false, false
	for rows.Next() { var seen string; if err = rows.Scan(&seen); err != nil { rows.Close(); return err }; seenAny = true; if networkKey(seen) == key { known = true } }
	rows.Close()
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO login_attempts(username,user_id,ip,success,occurred_at) VALUES($1,$2,$3,true,$4)`), strings.ToLower(username), userID, ip, time.Now().UTC()); err != nil { return err }
	if seenAny && !known {
		_ = s.Audit(ctx, userID, "auth.new_location", remote, map[string]any{"network": key})
		if notify && email != "" {
			body := fmt.Sprintf("Your NativeSSO account %q was just signed in to from a network it has not used recently (%s).\n\nIf this was you, no action is needed. If not, change your password now and review your security settings.\n", username, ip)
			_, _ = s.EnqueueEmail(ctx, email, "New sign-in to your account", body)
		}
	}
	return nil
}

// serviceLoginBlocked reports whether password checks made outside the web
// sign-in (LDAP, RADIUS, re-verification) must be refused: the username has
// collected maxFailuresPerUser failures from anywhere in the risk window.
func (s *Store) serviceLoginBlocked(ctx context.Context, username string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM login_attempts WHERE username=$1 AND success=false AND occurred_at>$2`), strings.ToLower(strings.TrimSpace(username)), time.Now().UTC().Add(-riskWindow)).Scan(&n)
	return n >= maxFailuresPerUser, err
}
