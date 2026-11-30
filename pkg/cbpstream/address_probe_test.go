package cbpstream

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/net/icmp"
)

func probeAvailability(t *testing.T) bool {
	t.Helper()
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func TestRankWithProbeOrdersByLatency(t *testing.T) {
	latencies := map[string]time.Duration{
		"direct.example:8443": 200 * time.Millisecond,
		"relay.example:8444":  26 * time.Millisecond,
	}
	probe := func(ctx context.Context, address string, timeout time.Duration) (time.Duration, error) {
		rtt, ok := latencies[address]
		if !ok {
			return 0, errors.New("unreachable")
		}
		return rtt, nil
	}
	ordered, rrts := rankWithProbe(context.Background(),
		[]string{"direct.example:8443", "silent.example:8443", "relay.example:8444"},
		300*time.Millisecond, probe)
	want := []string{"relay.example:8444", "direct.example:8443", "silent.example:8443"}
	for i := range want {
		if i >= len(ordered) || ordered[i] != want[i] {
			t.Fatalf("want %v, got %v", want, ordered)
		}
	}
	if len(ordered) != len(want) {
		t.Fatalf("want %v, got %v", want, ordered)
	}
	if rrts["relay.example:8444"] != 26*time.Millisecond {
		t.Fatalf("want relay rtt recorded, got %v", rrts)
	}
	if _, ok := rrts["silent.example:8443"]; ok {
		t.Fatalf("unresponsive candidate must not carry an rtt: %v", rrts)
	}
}

func TestRankDataAddressesPrefersResponsive(t *testing.T) {
	if !probeAvailability(t) {
		t.Skip("icmp ping socket not available in this environment")
	}
	dead := "10.255.255.1:8443" // unrouted, no echo reply
	live := "127.0.0.1:8443"
	ordered, rrts := rankDataAddresses(context.Background(), []string{dead, live}, 300*time.Millisecond)
	if len(ordered) != 2 {
		t.Fatalf("want 2 addresses, got %v", ordered)
	}
	if ordered[0] != live {
		t.Fatalf("want responsive address first, got %v", ordered)
	}
	if rrts[live] <= 0 {
		t.Fatalf("want measured rtt for %s, got %v", live, rrts)
	}
	if _, ok := rrts[dead]; ok {
		t.Fatalf("unresponsive address must not carry an rtt: %v", rrts)
	}
}

func TestRankDataAddressesSingleCandidateUnchanged(t *testing.T) {
	addresses := []string{"127.0.0.1:8443"}
	ordered, rrts := rankDataAddresses(context.Background(), addresses, time.Second)
	if len(ordered) != 1 || ordered[0] != addresses[0] {
		t.Fatalf("single candidate must pass through, got %v", ordered)
	}
	if len(rrts) != 0 {
		t.Fatalf("single candidate must not be probed, got %v", rrts)
	}
}

func TestDataEndpointBeforeLogin(t *testing.T) {
	c := &Client{}
	addr, rtt := c.DataEndpoint()
	if addr != "" || rtt != 0 {
		t.Fatalf("want empty endpoint, got %q %v", addr, rtt)
	}
}
