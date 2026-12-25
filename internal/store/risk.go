package store

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"nativesso/internal/clientaddr"
	"nativesso/internal/ratelimit"
)

// Login risk controls. They apply to password sign-in on the web interface.
const (
	riskWindow         = 15 * time.Minute
	maxFailuresPerPair = 5  // one username from one address
	maxFailuresPerUser = 20 // one username from anywhere (stops distributed guessing)
	maxFailuresPerIP   = 40 // one address across usernames (stops spraying)
	// maxFailuresPerKnownUser is the per-username limit on a network the user has signed in from. It is higher, so
	// strangers sending failures for a name cannot easily lock its owner out, but it is not unlimited.
	maxFailuresPerKnownUser = 100
	newLocationLookback     = 90 * 24 * time.Hour
)

// networkKey groups addresses: an IPv4 /24 or an IPv6 /48, so a roaming mobile
// address does not look like a new location every time.
func networkKey(ip string) string {
	ip = strings.TrimSuffix(ip, "/64") // addresses are stored as their /64 (see limitKey)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return parsed.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

func hostOf(remote string) string {
	if h, _, err := net.SplitHostPort(remote); err == nil {
		return h
	}
	return remote
}

// limitKey is how an address is recorded and counted: an IPv4 address, or an IPv6 /64. One subscriber controls a
// whole /64, so counting single IPv6 addresses would give an attacker unlimited "different" clients.
func limitKey(remote string) string { return ratelimit.ClientKey(remote) }

// servicePrefix marks failures of password checks made over LDAP, RADIUS and re-verification. They have their own
// budget, so guessing through one protocol neither escapes the per-address limits nor locks the web sign-in.
const servicePrefix = "svc:"

// WithRemote records the client address of a request, so password checks made outside the web sign-in
// (LDAP and RADIUS binds, re-verification) are counted against the real address.
func WithRemote(ctx context.Context, remote string) context.Context {
	return clientaddr.With(ctx, remote)
}

func remoteFrom(ctx context.Context) string { return clientaddr.From(ctx) }

type attemptBudget struct {
	where string
	limit int
	args  []any
}

// blockedFor returns how long until the most exhausted budget frees up.
func (s *Store) blockedFor(ctx context.Context, budgets []attemptBudget) (time.Duration, error) {
	since := time.Now().UTC().Add(-riskWindow)
	var longest time.Duration
	for _, b := range budgets {
		rows, err := s.db.QueryContext(ctx, s.query(`SELECT occurred_at FROM login_attempts WHERE success=false AND occurred_at>$1 AND `+b.where+` ORDER BY occurred_at DESC LIMIT `+fmt.Sprint(b.limit)), append([]any{since}, b.args...)...)
		if err != nil {
			return 0, err
		}
		var times []time.Time
		for rows.Next() {
			var t time.Time
			if err = rows.Scan(&t); err != nil {
				rows.Close()
				return 0, err
			}
			times = append(times, t)
		}
		rows.Close()
		if len(times) >= b.limit {
			if d := time.Until(times[b.limit-1].Add(riskWindow)); d > longest { // free again when the limit-th newest failure ages out
				longest = d
			}
		}
	}
	return longest, nil
}

// knownNetwork reports whether the user has signed in successfully from this network before.
func (s *Store) knownNetwork(ctx context.Context, username, ip string) bool {
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT ip FROM login_attempts WHERE username=$1 AND success=true AND occurred_at>$2`), username, time.Now().UTC().Add(-newLocationLookback))
	if err != nil {
		return false
	}
	defer rows.Close()
	key := networkKey(ip)
	for rows.Next() {
		var seen string
		if rows.Scan(&seen) == nil && networkKey(seen) == key {
			return true
		}
	}
	return false
}

// LoginBlocked reports whether a web sign-in attempt must be refused because of too many recent failures, and
// for how long. Failures stop counting once the account has a successful sign-in from the same address.
//
// The per-username limit (distributed guessing) is not applied to a network the user has signed in from
// before: otherwise anyone could lock any known user out by sending failures for the name, which is a denial of
// service rather than protection. Unfamiliar networks still hit it, and the per-address limits always apply.
func (s *Store) LoginBlocked(ctx context.Context, username, remote string) (time.Duration, error) {
	username, ip := strings.ToLower(strings.TrimSpace(username)), limitKey(remote)
	return s.blockedFor(ctx, s.loginBudgets(ctx, username, ip))
}

func (s *Store) loginBudgets(ctx context.Context, username, ip string) []attemptBudget {
	budgets := []attemptBudget{
		{`username=$2 AND ip=$3 AND NOT EXISTS (SELECT 1 FROM login_attempts s WHERE s.success=true AND s.username=login_attempts.username AND s.ip=login_attempts.ip AND s.occurred_at>login_attempts.occurred_at)`, maxFailuresPerPair, []any{username, ip}},
		{`ip=$2`, maxFailuresPerIP, []any{ip}},
	}
	limit := maxFailuresPerUser
	if s.knownNetwork(ctx, username, ip) {
		limit = maxFailuresPerKnownUser // still capped: a whole /24 or /48 is not one device (AU-6)
	}
	budgets = append(budgets, attemptBudget{`username=$2 AND ip NOT LIKE 'svc:%'`, limit, []any{username}})
	return budgets
}

// RecordLoginFailure notes a failed password sign-in. When the failures for one name reach the per-user limit it
// is audited once, so administrators hear about a name that is being attacked.
func (s *Store) RecordLoginFailure(ctx context.Context, username, remote string) error {
	username = strings.ToLower(strings.TrimSpace(username))
	if _, err := s.db.ExecContext(ctx, s.query(`INSERT INTO login_attempts(username,ip,success,occurred_at) VALUES($1,$2,false,$3)`), username, limitKey(remote), time.Now().UTC()); err != nil {
		return err
	}
	s.noteUnderAttack(ctx, username, remote)
	return nil
}

func (s *Store) noteUnderAttack(ctx context.Context, username, remote string) {
	var n int
	if err := s.db.QueryRowContext(ctx, s.query(`SELECT COUNT(*) FROM login_attempts WHERE username=$1 AND success=false AND occurred_at>$2`), username, time.Now().UTC().Add(-riskWindow)).Scan(&n); err == nil && n == maxFailuresPerUser {
		_ = s.Audit(ctx, "", "auth.account_under_attack", remote, map[string]any{"username": username, "failures": n})
	}
}

// RecordLoginSuccess notes a successful sign-in. When the account has signed in
// before but never from this network, it is audited and, if notify is set and
// the account has an email address, the user is told by email.
func (s *Store) RecordLoginSuccess(ctx context.Context, userID, username, email, remote string, notify bool) error {
	ip := limitKey(remote)
	key := networkKey(ip)
	rows, err := s.db.QueryContext(ctx, s.query(`SELECT ip FROM login_attempts WHERE user_id=$1 AND success=true AND occurred_at>$2`), userID, time.Now().UTC().Add(-newLocationLookback))
	if err != nil {
		return err
	}
	known, seenAny := false, false
	for rows.Next() {
		var seen string
		if err = rows.Scan(&seen); err != nil {
			rows.Close()
			return err
		}
		seenAny = true
		if networkKey(seen) == key {
			known = true
		}
	}
	rows.Close()
	if _, err = s.db.ExecContext(ctx, s.query(`INSERT INTO login_attempts(username,user_id,ip,success,occurred_at) VALUES($1,$2,$3,true,$4)`), strings.ToLower(username), userID, ip, time.Now().UTC()); err != nil {
		return err
	}
	if seenAny && !known {
		_ = s.Audit(ctx, userID, "auth.new_location", remote, map[string]any{"network": key})
		if notify && email != "" {
			body := fmt.Sprintf("Your NativeSSO account %q was just signed in to from a network it has not used recently (%s).\n\nIf this was you, no action is needed. If not, change your password now and review your security settings.\n", username, ip)
			_, _ = s.EnqueueEmail(ctx, email, "New sign-in to your account", body)
		}
	}
	return nil
}

// serviceLoginBlocked reports whether a password check made outside the web sign-in (LDAP, RADIUS,
// re-verification) must be refused. These have their own budget, counted per username, per (username, address)
// and per address, using the real client address, so guessing through them is limited like the web form and
// cannot lock the web sign-in.
func (s *Store) serviceLoginBlocked(ctx context.Context, username, remote string) (bool, error) {
	username, ip := strings.ToLower(strings.TrimSpace(username)), servicePrefix+limitKey(remote)
	wait, err := s.blockedFor(ctx, serviceBudgets(username, ip))
	return wait > 0, err
}

func serviceBudgets(username, ip string) []attemptBudget {
	return []attemptBudget{
		{`username=$2 AND ip=$3`, maxFailuresPerPair, []any{username, ip}},
		{`ip=$2`, maxFailuresPerIP, []any{ip}},
		{`username=$2 AND ip LIKE 'svc:%'`, maxFailuresPerUser, []any{username}},
	}
}

func (s *Store) recordServiceFailure(ctx context.Context, username, remote string) {
	username = strings.ToLower(strings.TrimSpace(username))
	_, _ = s.db.ExecContext(ctx, s.query(`INSERT INTO login_attempts(username,ip,success,occurred_at) VALUES($1,$2,false,$3)`), username, servicePrefix+limitKey(remote), time.Now().UTC())
	s.noteUnderAttack(ctx, username, remote)
}
