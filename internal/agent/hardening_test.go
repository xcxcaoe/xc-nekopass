package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/tlsinbound"
)

func TestProbeGuardThresholdAndExpiry(t *testing.T) {
	g := newProbeGuard(3, 60)
	base := time.Now()
	if g.isBanned("1.2.3.4", base) {
		t.Fatal("unexpected ban before failures")
	}
	if g.recordFailure("1.2.3.4", base) {
		t.Fatal("should not ban on failure 1")
	}
	if g.recordFailure("1.2.3.4", base.Add(time.Second)) {
		t.Fatal("should not ban on failure 2")
	}
	if !g.recordFailure("1.2.3.4", base.Add(2*time.Second)) {
		t.Fatal("expected ban on failure 3")
	}
	if !g.isBanned("1.2.3.4", base.Add(30*time.Second)) {
		t.Fatal("expected ip to remain banned within TTL")
	}
	if g.isBanned("1.2.3.4", base.Add(65*time.Second)) {
		t.Fatal("expected ban to expire after TTL")
	}
	if g.isBanned("5.6.7.8", base.Add(30*time.Second)) {
		t.Fatal("unrelated ip must not be banned")
	}
}

func TestTargetDNSCacheTCPFallbackAndStaleGrace(t *testing.T) {
	c := newTargetDNSCache()
	now := time.Now()
	c.nowFn = func() time.Time { return now }
	c.freshTTL = 30 * time.Second
	c.staleGrace = 5 * time.Minute

	udpCalls, tcpCalls := 0, 0
	c.lookupUDP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		udpCalls++
		return nil, errors.New("i/o timeout")
	}
	c.lookupTCP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		tcpCalls++
		return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
	}

	// UDP fails -> automatically recovers via TCP DNS fallback.
	addrs, err := c.Resolve(context.Background(), "origin.example.com", true)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "198.51.100.10" {
		t.Fatalf("expected TCP DNS fallback success, got addrs=%v err=%v", addrs, err)
	}
	if udpCalls != 1 || tcpCalls != 1 {
		t.Fatalf("expected 1 udp + 1 tcp call, got %d/%d", udpCalls, tcpCalls)
	}

	// Within fresh TTL -> served from cache without extra queries.
	addrs, err = c.Resolve(context.Background(), "origin.example.com", true)
	if err != nil || udpCalls != 1 {
		t.Fatalf("expected cached resolution, got udpCalls=%d err=%v", udpCalls, err)
	}

	// After fresh TTL, both UDP and TCP fail -> stale grace keeps live forwarding alive.
	now = now.Add(45 * time.Second)
	c.lookupTCP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		tcpCalls++
		return nil, errors.New("tcp timeout")
	}
	addrs, err = c.Resolve(context.Background(), "origin.example.com", true)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "198.51.100.10" {
		t.Fatalf("expected stale grace address on forwarding path, got %v %v", addrs, err)
	}

	// Health probes pass allowStaleOnError=false -> genuine outage must surface error.
	if _, err = c.Resolve(context.Background(), "origin.example.com", false); err == nil {
		t.Fatal("expected error when stale grace disabled")
	}
}

func TestFirewallRangeCompressionAndNftScript(t *testing.T) {
	ranges := compressPorts([]int{35681, 35683, 35682, 35684, 443, 35682})
	if got := formatPortRanges(ranges, "-"); got != "443,35681-35684" {
		t.Fatalf("unexpected compressed ranges: %q", got)
	}
	script := buildNftablesScript(compressPorts([]int{443}), compressPorts([]int{35681, 35682, 35683}))
	if !strings.Contains(script, "tcp dport { 443 } accept") || !strings.Contains(script, "udp dport { 35681-35683 } accept") {
		t.Fatalf("unexpected nft script:\n%s", script)
	}
	// Verify manager deduplicates identical specs and cleans up on disable.
	calls := 0
	mgr := newFirewallManager(nil)
	mgr.applyFn = func(_ context.Context, spec firewallSpec, _ map[string]bool) (*pb.FirewallStatus, map[string]bool) {
		calls++
		state := "synced"
		if !spec.enabled {
			state = "disabled"
		}
		return &pb.FirewallStatus{Enabled: spec.enabled, Backend: "mock", State: state, PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp)}, nil
	}
	spec := firewallSpec{enabled: true, udp: compressPorts([]int{35681, 35682})}
	mgr.sync(spec)
	mgr.sync(spec)
	if calls != 1 {
		t.Fatalf("expected deduplicated sync (1 call), got %d", calls)
	}
	mgr.cleanup()
	if calls != 2 || mgr.status().State != "disabled" {
		t.Fatalf("expected cleanup disable call, calls=%d status=%+v", calls, mgr.status())
	}
}

func TestProbeTCPTargetDetectsSelfSignedMismatchCert(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "origin-self.example.net"},
		DNSNames:     []string{"origin-self.example.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	st, err := OpenState(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	eng, err := NewEngine(st, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	res := eng.probeTargetWithSNI(context.Background(), "tcp", true, "www.apple.com", ln.Addr().String(), 3*time.Second)
	if res.Status != "ok" || res.TlsWarning != "self_signed_mismatch" || res.TlsCertSubject != "origin-self.example.net" {
		t.Fatalf("expected ok + self_signed_mismatch, got %+v", res)
	}
}

func TestQUICSalamanderRequiredCompatAndPortHopping(t *testing.T) {
	// Mock origin Hysteria2 server that replies with a QUIC Long Header carrying SCID,
	// then echoes subsequent 1-RTT packets back with a prefix.
	serverSCID := []byte{0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44}
	originConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer originConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := originConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if n > 0 && buf[0]&0xc0 == 0xc0 {
				// Reply with QUIC v1 Long Header containing serverSCID so Agent registers DCID for port hopping.
				reply := make([]byte, 0, 32)
				reply = append(reply, 0xc0, 0x00, 0x00, 0x00, 0x01)
				reply = append(reply, 4, 1, 2, 3, 4)
				reply = append(reply, byte(len(serverSCID)))
				reply = append(reply, serverSCID...)
				reply = append(reply, []byte("ORIGIN-INIT-OK")...)
				_, _ = originConn.WriteToUDP(reply, addr)
			} else if n > 0 {
				_, _ = originConn.WriteToUDP(append([]byte("ECHO:"), buf[:n]...), addr)
			}
		}
	}()

	// Allocate two adjacent UDP ports (main + hop).
	p1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	mainPort := p1.LocalAddr().(*net.UDPAddr).Port
	p2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		p1.Close()
		t.Fatal(err)
	}
	hopPort := p2.LocalAddr().(*net.UDPAddr).Port
	p1.Close()
	p2.Close()

	st, err := OpenState(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	eng, err := NewEngine(st, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	obfsKey := "salamander-e2e-secret-key"
	ctrl := &pb.ControlMessage{
		Revision: 1,
		Users: []*pb.UserPolicy{{
			Id: 1, Enabled: true, QuotaUnlimited: true, QuotaEpoch: 1, Issued: 1 << 30,
		}},
		Node: &pb.NodeConfig{
			Enabled:               true,
			ListenHost:            "127.0.0.1",
			MaxConnections:        100,
			DialTimeoutSeconds:    5,
			IdleTimeoutSeconds:    30,
			UdpIdleTimeoutSeconds: 30,
			TlsInbounds: []*pb.SharedTLSInbound{{
				Id:                      10,
				Port:                    int32(mainPort),
				Enabled:                 true,
				Passthrough:             true,
				RejectEmptySni:          true,
				MaxHandshakes:           64,
				HandshakeTimeoutSeconds: 5,
				QuicHopPorts:            big.NewInt(int64(hopPort)).String(),
				QuicObfsMode:            "required",
				QuicObfsKey:             obfsKey,
				ProbeBanThreshold:       5,
				ProbeBanSeconds:         60,
			}},
		},
		Rules: []*pb.Rule{{
			Id:           100,
			UserId:       1,
			Enabled:      true,
			Protocol:     "udp",
			TlsInboundId: 10,
			SniNames:     []string{"hy2.example.com"},
			Targets:      []string{originConn.LocalAddr().String()},
			Balance:      "random",
		}},
	}

	if err := eng.Apply(ctrl); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	clientObfs, err := tlsinbound.NewSalamanderObfuscator([]byte(obfsKey))
	if err != nil {
		t.Fatal(err)
	}
	plainInit := buildTestQUICInitialForAgent(t, "hy2.example.com")

	// 1. In "required" mode, plaintext QUIC Initial must be silently dropped (0 bytes reply).
	rawClient, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: mainPort})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawClient.Write(plainInit)
	_ = rawClient.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	tmp := make([]byte, 2048)
	if n, rerr := rawClient.Read(tmp); rerr == nil && n > 0 {
		rawClient.Close()
		t.Fatalf("expected plaintext probe dropped in required mode, got %d bytes", n)
	}
	rawClient.Close()

	// 2. Salamander-obfuscated QUIC Initial on mainPort succeeds and returns Salamander-obfuscated origin reply.
	obfsClient, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer obfsClient.Close()

	wireInit := make([]byte, len(plainInit)+tlsinbound.SalamanderSaltLen)
	wn := clientObfs.ObfuscateTo(plainInit, wireInit)
	if _, err := obfsClient.WriteToUDP(wireInit[:wn], &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: mainPort}); err != nil {
		t.Fatal(err)
	}
	_ = obfsClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	rn, _, err := obfsClient.ReadFromUDP(tmp)
	if err != nil {
		t.Fatalf("expected obfuscated reply on mainPort: %v", err)
	}
	dec := make([]byte, rn)
	dn := clientObfs.DeobfuscateTo(tmp[:rn], dec)
	if dn == 0 || !strings.Contains(string(dec[:dn]), "ORIGIN-INIT-OK") {
		t.Fatalf("unexpected deobfuscated reply: len=%d body=%q", dn, string(dec[:dn]))
	}

	// 3. Hop to hopPort using a 1-RTT Short Header packet carrying serverSCID (obfuscated with Salamander).
	shortPkt := append([]byte{0x43}, serverSCID...)
	shortPkt = append(shortPkt, []byte("HOP-PAYLOAD")...)
	wireHop := make([]byte, len(shortPkt)+tlsinbound.SalamanderSaltLen)
	hn := clientObfs.ObfuscateTo(shortPkt, wireHop)
	if _, err := obfsClient.WriteToUDP(wireHop[:hn], &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: hopPort}); err != nil {
		t.Fatal(err)
	}
	_ = obfsClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	rn2, _, err := obfsClient.ReadFromUDP(tmp)
	if err != nil {
		t.Fatalf("expected obfuscated reply after hopping to hopPort: %v", err)
	}
	dn2 := clientObfs.DeobfuscateTo(tmp[:rn2], dec)
	if dn2 == 0 || !strings.Contains(string(dec[:dn2]), "HOP-PAYLOAD") {
		t.Fatalf("unexpected hopped reply: len=%d body=%q", dn2, string(dec[:dn2]))
	}
}
