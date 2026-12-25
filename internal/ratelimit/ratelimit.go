// Package ratelimit is a small token-bucket limiter keyed by client, shared by the
// HTTP, LDAP and RADIUS servers so that a limit means the same thing in each.
package ratelimit

import (
	"net"
	"sort"
	"sync"
	"time"
)

// MaxKeys bounds memory: a caller that varies the key cannot grow the table without limit.
const MaxKeys = 50000

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a per-key token bucket.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	max     int
}

// New returns a limiter holding at most MaxKeys keys.
func New() *Limiter { return NewWithMax(MaxKeys) }

// NewWithMax returns a limiter holding at most max keys.
func NewWithMax(max int) *Limiter { return &Limiter{buckets: map[string]*bucket{}, max: max} }

// Len is the number of keys currently tracked.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// Allow takes one token from key's bucket (capacity burst, refilled perSecond) and reports whether one was left.
func (l *Limiter) Allow(key string, burst int, perSecond float64) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) >= l.max {
		l.evict(now)
	}
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: float64(burst), last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * perSecond
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// evict drops idle keys first and, if the table is still full, the least recently used tenth. It never
// forgets everyone at once: clearing the whole table would let an attacker reset every other client's limit
// just by presenting enough distinct keys.
func (l *Limiter) evict(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.last) > 5*time.Minute {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) < l.max {
		return
	}
	type entry struct {
		key  string
		last time.Time
	}
	all := make([]entry, 0, len(l.buckets))
	for k, b := range l.buckets {
		all = append(all, entry{k, b.last})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].last.Before(all[j].last) })
	for _, e := range all[:len(all)/10+1] {
		delete(l.buckets, e.key)
	}
}

// ClientKey identifies a client by network: an IPv4 address, or an IPv6 /64 (one subscriber normally
// controls a whole /64, so per-address limits would not limit anything).
func ClientKey(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return host
}

// CoarseKey is the wider bucket for IPv6 clients: the /48 that contains the client's /64. It is empty for IPv4,
// where ClientKey is already as narrow as the address. A holder of many /64s can rotate ClientKey, but not this.
func CoarseKey(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
	}
	return ""
}
