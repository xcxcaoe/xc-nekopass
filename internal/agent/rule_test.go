package agent

import (
	"context"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type addressedConn struct{ net.Conn }

func (c addressedConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 3456}
}
func (c addressedConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 4567}
}
func TestProxyRoundTripPreservesPayload(t *testing.T) {
	for _, tt := range []struct {
		name, mode, src, dst, expectedDst string
		compat                            bool
	}{
		{"v1_ipv4", "v1", "192.0.2.3:1234", "198.51.100.2:443", "198.51.100.2:443", false},
		{"v1_ipv6", "v1", "[2001:db8::3]:1234", "[2001:db8::4]:443", "[2001:db8::4]:443", false},
		{"v2_ipv4", "v2", "192.0.2.3:1234", "198.51.100.2:443", "198.51.100.2:443", false},
		{"v2_ipv6", "v2", "[2001:db8::3]:1234", "[2001:db8::4]:443", "[2001:db8::4]:443", false},
		{"compat_v1", "v1", "192.0.2.3:1234", "198.51.100.2:443", "198.51.100.2:443", true},
		{"compat_v2_ipv4", "v2", "192.0.2.3:1234", "198.51.100.2:443", "0.0.0.0:0", true},
		{"compat_v2_ipv6", "v2", "[2001:db8::3]:1234", "[2001:db8::4]:443", "[::]:0", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := netip.MustParseAddrPort(tt.src)
			addresses := proxyAddresses{src, netip.MustParseAddrPort(tt.dst)}
			want := proxyAddresses{src, netip.MustParseAddrPort(tt.expectedDst)}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			done := make(chan error, 1)
			go func() {
				err := writeProxy(a, tt.mode, addresses, tt.compat)
				if err == nil {
					_, err = a.Write([]byte("payload"))
				}
				a.Close()
				done <- err
			}()
			conn, got, err := readProxy(addressedConn{b}, tt.mode, []string{"127.0.0.0/8"})
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatalf("got %+v want %+v", got, want)
			}
			payload, err := io.ReadAll(conn)
			if err != nil || string(payload) != "payload" {
				t.Fatalf("%q %v", payload, err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestProxyRejectsUntrustedAndMalformed(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, _, err := readProxy(addressedConn{b}, "v1", []string{"192.0.2.0/24"}); err == nil {
		t.Fatal("untrusted proxy accepted")
	}
	go func() { _, _ = a.Write([]byte("PROXY TCP4 spoofed 192.0.2.1 20 30\r\n")); a.Close() }()
	if _, _, err := readProxy(addressedConn{b}, "v1", []string{"127.0.0.1/32"}); err == nil {
		t.Fatal("malformed proxy accepted")
	}
}
func TestRuleConnectionAndIPLimits(t *testing.T) {
	r := newRuleRuntime(&pb.Rule{IpLimit: 1, ConnectionLimit: 2})
	if !r.open() || !r.open() || r.open() {
		t.Fatal("connection limit")
	}
	r.close()
	if !r.open() {
		t.Fatal("connection not released")
	}
	if !r.addIP("1.1.1.1") || !r.addIP("1.1.1.1") || r.addIP("2.2.2.2") {
		t.Fatal("IP limit")
	}
	r.removeIP("1.1.1.1")
	if r.addIP("2.2.2.2") {
		t.Fatal("IP released too soon")
	}
	r.removeIP("1.1.1.1")
	if !r.addIP("2.2.2.2") {
		t.Fatal("IP not released")
	}
}
func TestTargetSelectionAndFallback(t *testing.T) {
	r := newRuleRuntime(&pb.Rule{Targets: []string{"a", "b"}, Balance: "round_robin"})
	if r.selectTarget(nil) != 0 || r.selectTarget(nil) != 1 || r.selectTarget(nil) != 0 {
		t.Fatal("round robin")
	}
	r.policy.Balance = "least_connections"
	if r.selectTarget(nil) != 1 {
		t.Fatal("least connections")
	}
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	dead.Close()
	r = newRuleRuntime(&pb.Rule{Targets: []string{deadAddr, target.Addr().String()}, Balance: "round_robin"})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, release, err := r.dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	release()
	if r.targetActive[0] != 0 || r.targetActive[1] != 0 {
		t.Fatal("target connection count leaked")
	}
}
func TestRuleLimiterSharedBothDirections(t *testing.T) {
	r := newRuleRuntime(&pb.Rule{SpeedBps: 128 << 10})
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				if err := r.limiter.WaitN(context.Background(), BufferSize); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed < 1500*time.Millisecond || elapsed > 6*time.Second {
		t.Fatalf("rule combined limit %v", elapsed)
	}
}

func TestLeastTrafficIPHashFailoverAndCooldown(t *testing.T) {
	// 1. least_traffic prefers target with lower real forwarded traffic
	r := newRuleRuntime(&pb.Rule{Targets: []string{"t0", "t1", "t2"}, Balance: "least_traffic"})
	r.targetTrafficCounter(0).Add(10 << 20)
	r.targetTrafficCounter(2).Add(5 << 20)
	chosen := r.selectTargetFor(nil, "198.51.100.1")
	if chosen != 1 {
		t.Fatalf("expected least_traffic to select target 1, got %d", chosen)
	}
	r.releaseTarget(chosen)

	// 2. ip_hash sticks same client IP to same target and falls over cleanly when excluded or cooled down
	r = newRuleRuntime(&pb.Rule{Targets: []string{"t0", "t1", "t2"}, Balance: "ip_hash"})
	first := r.selectTargetFor(nil, "203.0.113.10")
	r.releaseTarget(first)
	for i := 0; i < 15; i++ {
		got := r.selectTargetFor(nil, "203.0.113.10")
		r.releaseTarget(got)
		if got != first {
			t.Fatalf("ip_hash did not stick client IP: expected %d, got %d", first, got)
		}
	}
	// Trigger cooldown on the sticky target and verify automatic failover to next healthy target
	r.recordTargetFailure(first)
	r.recordTargetFailure(first)
	next := r.selectTargetFor(nil, "203.0.113.10")
	r.releaseTarget(next)
	if next == first {
		t.Fatalf("expected cooled-down target %d to be skipped", first)
	}

	// 3. failover strictly uses primary target 0 until cooled down, then shifts to 1 and recovers
	r = newRuleRuntime(&pb.Rule{Targets: []string{"primary", "backup"}, Balance: "failover"})
	for i := 0; i < 5; i++ {
		got := r.selectTargetFor(nil, "")
		r.releaseTarget(got)
		if got != 0 {
			t.Fatalf("expected failover to pick primary 0, got %d", got)
		}
	}
	r.recordTargetFailure(0)
	r.recordTargetFailure(0)
	if got := r.selectTargetFor(nil, ""); got != 1 {
		t.Fatalf("expected failover to switch to backup 1 after primary cooldown, got %d", got)
	} else {
		r.releaseTarget(got)
	}
	r.recordTargetSuccess(0)
	if got := r.selectTargetFor(nil, ""); got != 0 {
		t.Fatalf("expected failover to return to primary 0 after recovery, got %d", got)
	} else {
		r.releaseTarget(got)
	}
	// If all targets are cooled down, fallback still returns a valid target instead of -1
	r.recordTargetFailure(0)
	r.recordTargetFailure(0)
	r.recordTargetFailure(1)
	r.recordTargetFailure(1)
	if got := r.selectTargetFor(nil, ""); got < 0 {
		t.Fatalf("expected fallback target when all targets cooled down, got %d", got)
	} else {
		r.releaseTarget(got)
	}
}
