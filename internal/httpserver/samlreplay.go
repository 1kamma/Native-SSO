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

// samlIDTTL is how long a used request ID is remembered; it covers the whole acceptance window.
const samlIDTTL = 2*samlClockSkew + time.Minute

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

// checkSignedSAMLRequest applies the freshness and destination rules to a request from a service provider that
// registered a signing certificate. destination is the endpoint that received it.
func checkSignedSAMLRequest(issueInstant time.Time, requestDestination, destination string, now time.Time) error {
	if issueInstant.IsZero() {
		return fmt.Errorf("the request has no valid IssueInstant")
	}
	if d := now.Sub(issueInstant); d > samlClockSkew || d < -samlClockSkew {
		return fmt.Errorf("the request is not current (IssueInstant %s)", issueInstant.UTC().Format(time.RFC3339))
	}
	if requestDestination != "" && requestDestination != destination {
		return fmt.Errorf("the request is addressed to %q, not to this endpoint", requestDestination)
	}
	return nil
}
