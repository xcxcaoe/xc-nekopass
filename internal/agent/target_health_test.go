package agent

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

func TestProbeTargetTCPAndUDPClassifications(t *testing.T) {
	state, err := OpenState(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	engine, err := NewEngine(state, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	// 1. Live TCP target -> ok with positive latency
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, acceptErr := tcpLn.Accept()
			if acceptErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	okRes := engine.probeTarget(context.Background(), "tcp", false, tcpLn.Addr().String(), 2*time.Second)
	if okRes.Status != "ok" || okRes.ErrorCode != "ok" || okRes.LatencyMs < 1 {
		t.Fatalf("expected live TCP ok, got %+v", okRes)
	}

	// 2. Closed TCP port -> error port_refused
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()
	deadRes := engine.probeTarget(context.Background(), "tcp", false, deadAddr, 2*time.Second)
	if deadRes.Status != "error" || deadRes.ErrorCode != "port_refused" {
		t.Fatalf("expected closed TCP port_refused, got %+v", deadRes)
	}

	// 3. Invalid target & unresolvable DNS -> error
	invRes := engine.probeTarget(context.Background(), "tcp", false, "127.0.0.1:20000-20010", 2*time.Second)
	if invRes.Status != "error" || invRes.ErrorCode != "invalid" {
		t.Fatalf("expected invalid tcp port range, got %+v", invRes)
	}
	dnsRes := engine.probeTarget(context.Background(), "tcp", false, "nonexistent.target.invalid:443", 2*time.Second)
	if dnsRes.Status != "error" || dnsRes.ErrorCode != "dns_failed" {
		t.Fatalf("expected dns_failed, got %+v", dnsRes)
	}

	// 4. Policy denied CIDR -> policy_denied without dialing
	pol, err := targetPolicy(true, []string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	engine.targetPolicy.Store(pol)
	deniedRes := engine.probeTarget(context.Background(), "tcp", false, tcpLn.Addr().String(), 2*time.Second)
	if deniedRes.Status != "error" || deniedRes.ErrorCode != "policy_denied" {
		t.Fatalf("expected policy_denied, got %+v", deniedRes)
	}
	engine.targetPolicy.Store(nil)

	// 5. Responding UDP / QUIC target -> ok
	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := udpEcho.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n > 0 {
				_, _ = udpEcho.WriteTo([]byte{0xf1, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8}, addr)
			}
		}
	}()
	udpOk := engine.probeTarget(context.Background(), "udp", true, udpEcho.LocalAddr().String(), 2*time.Second)
	if udpOk.Status != "ok" || udpOk.ErrorCode != "ok" {
		t.Fatalf("expected responding UDP ok, got %+v", udpOk)
	}

	// 6. Silent UDP listener: plain UDP -> unknown/udp_silent; shared QUIC SNI -> error/timeout
	udpSilent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpSilent.Close()
	plainSilent := engine.probeTarget(context.Background(), "udp", false, udpSilent.LocalAddr().String(), 400*time.Millisecond)
	if plainSilent.Status != "unknown" || plainSilent.ErrorCode != "udp_silent" {
		t.Fatalf("expected plain silent UDP unknown/udp_silent, got %+v", plainSilent)
	}
	quicSilent := engine.probeTarget(context.Background(), "udp", true, udpSilent.LocalAddr().String(), 400*time.Millisecond)
	if quicSilent.Status != "error" || quicSilent.ErrorCode != "timeout" {
		t.Fatalf("expected shared QUIC silent UDP error/timeout, got %+v", quicSilent)
	}
}

func TestTargetHealthMonitorInstantCheckAndDialCallback(t *testing.T) {
	state, err := OpenState(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	engine, err := NewEngine(state, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	engine.targetHealth.probeFn = func(_ context.Context, _ string, _ bool, target string) *pb.TargetHealth {
		if target == "good.example:443" {
			return &pb.TargetHealth{Target: target, Status: "ok", ErrorCode: "ok", LatencyMs: 18, CheckedUnix: time.Now().Unix()}
		}
		return &pb.TargetHealth{Target: target, Status: "error", ErrorCode: "port_refused", ErrorMessage: "端口拒绝连接", CheckedUnix: time.Now().Unix()}
	}

	engine.targetHealth.updateRules(map[int64]*targetRuleSpec{
		77: {ruleID: 77, protocol: "tcp", targets: []string{"good.example:443", "bad.example:443"}},
	})
	engine.targetHealth.enqueueChecks([]*pb.TargetCheckRequest{{
		RequestId: "req-1",
		Protocol:  "tcp",
		RuleId:    77,
		Targets:   []string{"good.example:443", "bad.example:443"},
	}})

	select {
	case <-engine.wakeControl():
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for wakeControl signal")
	}

	report, err := engine.Report()
	if err != nil {
		t.Fatal(err)
	}
	if len(report.TargetCheckResults) != 1 || report.TargetCheckResults[0].RequestId != "req-1" || len(report.TargetCheckResults[0].Targets) != 2 {
		t.Fatalf("unexpected check results: %+v", report.TargetCheckResults)
	}
	if report.TargetCheckResults[0].Targets[0].Status != "ok" || report.TargetCheckResults[0].Targets[1].Status != "error" {
		t.Fatalf("unexpected target statuses: %+v", report.TargetCheckResults[0].Targets)
	}
	if len(report.RuleTargetHealth) != 1 || report.RuleTargetHealth[0].RuleId != 77 {
		t.Fatalf("expected rule target health snapshot, got %+v", report.RuleTargetHealth)
	}

	// Verify background periodic monitor loop also probes when started
	engine.targetHealth.probeInterval = 50 * time.Millisecond
	engine.targetHealth.updateRules(map[int64]*targetRuleSpec{
		88: {ruleID: 88, protocol: "tcp", targets: []string{"good.example:443"}},
	})
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	engine.startTargetHealth(bgCtx)
	deadline := time.Now().Add(2 * time.Second)
	foundBg := false
	for time.Now().Before(deadline) {
		rep, repErr := engine.Report()
		if repErr != nil {
			t.Fatal(repErr)
		}
		for _, rh := range rep.RuleTargetHealth {
			if rh.RuleId == 88 && len(rh.Targets) == 1 && rh.Targets[0].Status == "ok" {
				foundBg = true
				break
			}
		}
		if foundBg {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !foundBg {
		t.Fatal("expected background targetHealth loop to probe rule 88")
	}
}
