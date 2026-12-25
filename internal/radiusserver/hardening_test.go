package radiusserver

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// L-3: disabling a client takes effect without a restart.
func TestDisabledClientStopsBeingAnsweredAfterReload(t *testing.T) {
	active := []Client{{Name: "switch", Network: "192.0.2.0/24", Secret: "switch-secret-long-enough", AllowPAP: true}}
	server, err := New(Config{Clients: active, Reload: func(context.Context) ([]Client, error) { return active, nil }}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("192.0.2.10")
	if server.clientForIP(ip) == nil {
		t.Fatal("the client is not known")
	}
	active = nil // an administrator disables it
	server.reloadedAt = time.Now().Add(-2 * ReloadInterval)
	server.maybeReload()
	if server.clientForIP(ip) != nil {
		t.Fatal("a disabled client is still answered")
	}
	// a failing reload keeps what is in use
	active = []Client{{Name: "switch", Network: "192.0.2.0/24", Secret: "switch-secret-long-enough", AllowPAP: true}}
	server.reloadedAt = time.Now().Add(-2 * ReloadInterval)
	server.maybeReload()
	if server.clientForIP(ip) == nil {
		t.Fatal("re-enabled client not picked up")
	}
	server.config.Reload = func(context.Context) ([]Client, error) { return nil, errors.New("database down") }
	server.reloadedAt = time.Now().Add(-2 * ReloadInterval)
	server.maybeReload()
	if server.clientForIP(ip) == nil {
		t.Fatal("a failed reload dropped the clients")
	}
}

// L-4: a retransmitted or replayed request is answered from the cache, not processed again.
func TestReplayedRequestIsRecognised(t *testing.T) {
	server, err := New(Config{Clients: []Client{{Name: "nas", Network: "192.0.2.0/24", Secret: "nas-secret-long-enough-1", AllowPAP: true, AllowAccounting: true}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	remote := &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 1812}
	request := radiusPacket{code: 4, identifier: 9}
	copy(request.authenticator[:], "0123456789abcdef")
	key := replayKey(remote, request)
	if seen, _ := server.seenRecently(key); seen {
		t.Fatal("a first request was treated as a replay")
	}
	server.rememberResponse(key, []byte("answer"))
	if seen, cached := server.seenRecently(key); !seen || string(cached) != "answer" {
		t.Fatalf("a retransmission was not recognised: %v %q", seen, cached)
	}
	other := request
	other.identifier = 10
	if seen, _ := server.seenRecently(replayKey(remote, other)); seen {
		t.Fatal("a different identifier was treated as a replay")
	}
	server.replays[key] = replayEntry{at: time.Now().Add(-2 * replayWindow)}
	if seen, _ := server.seenRecently(key); seen {
		t.Fatal("an old entry still counts as a replay")
	}
}

// LD-5: a full replay cache evicts old entries instead of dropping every new request.
func TestFullReplayCacheDoesNotBlockNewRequests(t *testing.T) {
	server, err := New(Config{Clients: []Client{{Name: "nas", Network: "192.0.2.0/24", Secret: "nas-secret-long-enough-1", AllowPAP: true}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 10000; i++ {
		server.replays[time.Duration(i).String()] = replayEntry{at: now}
	}
	if seen, _ := server.seenRecently("fresh-request"); seen {
		t.Fatal("a new request was dropped because the cache was full")
	}
	if len(server.replays) > 10000 {
		t.Fatalf("cache grew past its cap: %d", len(server.replays))
	}
}

// L-5: spoofed sources cannot flood the log.
func TestUnknownClientWarningsAreRateLimited(t *testing.T) {
	server, _ := New(Config{Clients: []Client{{Name: "nas", Network: "192.0.2.0/24", Secret: "nas-secret-long-enough-1", AllowPAP: true}}}, nil)
	allowed := 0
	for i := 0; i < 500; i++ {
		ip := net.IPv4(198, 51, byte(i/250), byte(i%250+1))
		if server.warnLimiter.Allow("unknown|"+ip.String(), 1, 1.0/60) && server.warnLimiter.Allow("unknown|all", 10, 10.0/60) {
			allowed++
		}
	}
	if allowed > 12 {
		t.Errorf("%d warnings from 500 spoofed sources", allowed)
	}
}
