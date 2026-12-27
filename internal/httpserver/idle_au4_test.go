package httpserver

import (
	"net/http"
	"testing"
)

// AU-4: static files and same-site cross-origin subresource requests do not reset the idle clock.
func TestOnlySameOriginRequestsCountAsActivity(t *testing.T) {
	f, clock := newIdleFixture(t)
	idleToken(f)
	get := func(path, site string) {
		t.Helper()
		req, _ := http.NewRequest("GET", f.issuer+path, nil)
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		f.do(req)
	}
	before := clock.touches
	get("/static/app.css", "same-origin")
	get("/login", "same-site")
	get("/login", "cross-site")
	if clock.touches != before {
		t.Fatalf("%d requests that must not count reset the idle clock", clock.touches-before)
	}
	get("/login", "same-origin")
	get("/login", "none")
	if clock.touches != before+2 {
		t.Fatalf("same-origin navigations counted %d times, want 2", clock.touches-before)
	}
}
