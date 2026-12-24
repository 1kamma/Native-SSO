package httpserver

import (
	"fmt"
	"sync"
	"time"
)

// S-2: a signed SAML request (redirect-binding signature or enveloped XML signature) used to be valid forever:
// IssueInstant, Destination and NotOnOrAfter were not checked and no ID was remembered, so one captured signed
// request could be replayed indefinitely (for single logout: to sign the same user out again and again).

// samlClockSkew is how far a request's IssueInstant may be from now.
const samlClockSkew = 5 * time.Minute

// samlLoginWindow is how long after a request was first accepted its sign-in may take (password, second factor,
// password manager, a phone to find) before the redirect brings the same request back.
const samlLoginWindow = 30 * time.Minute

// samlIDTTL is how long a request ID is remembered; it covers the whole sign-in window.
const samlIDTTL = samlLoginWindow + 5*time.Minute

// idCache remembers consumed request IDs. It is per process: with several nodes a replay is only refused on the
// node that saw the original, but the freshness window still bounds it.
type idCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

const maxRememberedIDs = 100000

// consume records key and reports whether it was new.
func (c *idCache) consume(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]time.Time{}
	}
	if len(c.seen) >= maxRememberedIDs {
		for k, at := range c.seen {
			if now.Sub(at) > samlIDTTL {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= maxRememberedIDs {
			return false // under flood, refuse rather than forget
		}
	}
	if at, ok := c.seen[key]; ok && now.Sub(at) <= samlIDTTL {
		return false
	}
	c.seen[key] = now
	return true
}

// has reports whether key was recorded within ttl; put records it.
func (c *idCache) has(key string, now time.Time, ttl time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	at, ok := c.seen[key]
	return ok && now.Sub(at) <= ttl
}

func (c *idCache) put(key string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]time.Time{}
	}
	if len(c.seen) < maxRememberedIDs {
		c.seen[key] = now
	}
}

// checkSignedSAMLRequest applies the destination rule, and when checkFresh is set the freshness rule, to a request
// from a service provider that registered a signing certificate. destination is the endpoint that received it.
// Freshness is measured when the request is first accepted: the return from the sign-in page presents the same
// request again, and the SP fixed its IssueInstant long before the user finished typing.
func checkSignedSAMLRequest(issueInstant time.Time, requestDestination, destination string, now time.Time, checkFresh bool) error {
	if checkFresh {
		if issueInstant.IsZero() {
			return fmt.Errorf("the request has no valid IssueInstant")
		}
		if d := now.Sub(issueInstant); d > samlClockSkew || d < -samlClockSkew {
			return fmt.Errorf("the request is not current (IssueInstant %s)", issueInstant.UTC().Format(time.RFC3339))
		}
	}
	if requestDestination != "" && requestDestination != destination {
		return fmt.Errorf("the request is addressed to %q, not to this endpoint", requestDestination)
	}
	return nil
}
