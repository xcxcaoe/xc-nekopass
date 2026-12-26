package agent

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/tlsinbound"
	"google.golang.org/protobuf/proto"
)

type portRange struct {
	start int
	end   int
}

type firewallSpec struct {
	enabled bool
	tcp     []portRange
	udp     []portRange
}

func compressPorts(ports []int) []portRange {
	if len(ports) == 0 {
		return nil
	}
	valid := make([]int, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			valid = append(valid, p)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	slices.Sort(valid)
	valid = slices.Compact(valid)
	out := make([]portRange, 0, len(valid))
	cur := portRange{start: valid[0], end: valid[0]}
	for _, p := range valid[1:] {
		if p == cur.end+1 {
			cur.end = p
			continue
		}
		out = append(out, cur)
		cur = portRange{start: p, end: p}
	}
	out = append(out, cur)
	return out
}

func formatPortRanges(ranges []portRange, sep string) string {
	if len(ranges) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.start == r.end {
			parts = append(parts, strconv.Itoa(r.start))
		} else {
			parts = append(parts, fmt.Sprintf("%d%s%d", r.start, sep, r.end))
		}
	}
	return strings.Join(parts, ",")
}

func summarizeFirewallPorts(tcp, udp []portRange) string {
	var parts []string
	if s := formatPortRanges(tcp, "-"); s != "" {
		parts = append(parts, "TCP:"+s)
	}
	if s := formatPortRanges(udp, "-"); s != "" {
		parts = append(parts, "UDP:"+s)
	}
	if len(parts) == 0 {
		return "无活跃端口"
	}
	return strings.Join(parts, " | ")
}

func (s firewallSpec) signature() string {
	if !s.enabled {
		return "disabled"
	}
	return "on|" + formatPortRanges(s.tcp, "-") + "|" + formatPortRanges(s.udp, "-")
}

func buildNftablesScript(tcp, udp []portRange) string {
	var b strings.Builder
	b.WriteString("table inet nekopass_auto {\n")
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority -5; policy accept;\n")
	if len(tcp) > 0 {
		b.WriteString("    tcp dport { ")
		b.WriteString(formatPortRanges(tcp, "-"))
		b.WriteString(" } accept\n")
	}
	if len(udp) > 0 {
		b.WriteString("    udp dport { ")
		b.WriteString(formatPortRanges(udp, "-"))
		b.WriteString(" } accept\n")
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

type firewallManager struct {
	mu             sync.Mutex
	lastSig        string
	lastStatus     *pb.FirewallStatus
	managedFwdPort map[string]bool
	applyFn        func(ctx context.Context, spec firewallSpec, prevManaged map[string]bool) (*pb.FirewallStatus, map[string]bool)
	wakeFn         func()
	pending        chan firewallSpec
	stopCh         chan struct{}
	doneCh         chan struct{}
	startOnce      sync.Once
	started        bool
}

func newFirewallManager(wakeFn func()) *firewallManager {
	return &firewallManager{
		managedFwdPort: map[string]bool{},
		applyFn:        applyHostFirewall,
		wakeFn:         wakeFn,
		pending:        make(chan firewallSpec, 1),
		stopCh:         make(chan struct{}),
		doneCh:         make(chan struct{}),
	}
}

func (m *firewallManager) enqueue(spec firewallSpec) {
	if m == nil {
		return
	}
	m.startOnce.Do(func() {
		m.mu.Lock()
		m.started = true
		m.mu.Unlock()
		go m.loop()
	})
	select {
	case <-m.stopCh:
		return
	default:
	}
	// Replace any stale pending spec so rapid config changes coalesce cleanly.
	select {
	case <-m.pending:
	default:
	}
	select {
	case m.pending <- spec:
	default:
	}
}

func (m *firewallManager) loop() {
	defer close(m.doneCh)
	for {
		select {
		case <-m.stopCh:
			return
		case spec := <-m.pending:
			m.sync(spec)
		}
	}
}

func (m *firewallManager) sync(spec firewallSpec) {
	if m == nil {
		return
	}
	sig := spec.signature()
	m.mu.Lock()
	// Avoid re-invoking host firewall commands when nothing changed and last sync succeeded or is cleanly disabled.
	if sig == m.lastSig && m.lastStatus != nil && (m.lastStatus.State == "synced" || m.lastStatus.State == "disabled") {
		m.mu.Unlock()
		return
	}
	prevManaged := make(map[string]bool, len(m.managedFwdPort))
	for k, v := range m.managedFwdPort {
		prevManaged[k] = v
	}
	fn := m.applyFn
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	status, nextManaged := fn(ctx, spec, prevManaged)
	if status == nil {
		status = &pb.FirewallStatus{Enabled: spec.enabled, State: "disabled", SyncedUnix: time.Now().Unix()}
	}
	if status.SyncedUnix == 0 {
		status.SyncedUnix = time.Now().Unix()
	}

	m.mu.Lock()
	m.lastSig = sig
	m.lastStatus = status
	if nextManaged != nil {
		m.managedFwdPort = nextManaged
	} else {
		m.managedFwdPort = map[string]bool{}
	}
	wake := m.wakeFn
	m.mu.Unlock()
	if wake != nil {
		wake()
	}
}

func (m *firewallManager) status() *pb.FirewallStatus {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastStatus == nil {
		return nil
	}
	return proto.Clone(m.lastStatus).(*pb.FirewallStatus)
}

func (m *firewallManager) cleanup() {
	if m == nil {
		return
	}
	m.mu.Lock()
	wasStarted := m.started
	hadManaged := m.lastSig != "" && m.lastSig != "disabled"
	m.mu.Unlock()
	if wasStarted {
		select {
		case <-m.stopCh:
		default:
			close(m.stopCh)
		}
		<-m.doneCh
	}
	if !hadManaged {
		return
	}
	m.sync(firewallSpec{enabled: false})
}

// collectFirewallSpecLocked gathers all currently active listening ports owned by
// this Engine (direct rules, shared TLS/QUIC inbounds + hop ranges, tunnel exit, ACME HTTP).
func (e *Engine) collectFirewallSpecLocked(c *pb.ControlMessage) firewallSpec {
	if c == nil || c.Node == nil || !c.Node.Enabled || !c.Node.AutoFirewall {
		return firewallSpec{enabled: false}
	}
	var tcpPorts, udpPorts []int
	for _, l := range e.listeners {
		if l != nil && l.rule != nil && l.rule.ListenPort > 0 {
			tcpPorts = append(tcpPorts, int(l.rule.ListenPort))
		}
	}
	for _, l := range e.udpListeners {
		if l != nil && l.rule != nil && l.rule.ListenPort > 0 {
			udpPorts = append(udpPorts, int(l.rule.ListenPort))
		}
	}
	for _, l := range e.tlsInbounds {
		if l != nil {
			if snap := l.snapshot.Load(); snap != nil && snap.config != nil && snap.config.Port > 0 {
				tcpPorts = append(tcpPorts, int(snap.config.Port))
			}
		}
	}
	for _, l := range e.quicInbounds {
		if l != nil {
			for p := range l.conns {
				if p > 0 {
					udpPorts = append(udpPorts, p)
				}
			}
			if snap := l.snapshot.Load(); snap != nil && snap.config != nil && snap.config.Port > 0 {
				udpPorts = append(udpPorts, int(snap.config.Port))
				if extra, _, err := tlsinbound.ParseQUICHopPorts(snap.config.QuicHopPorts, int(snap.config.Port)); err == nil {
					udpPorts = append(udpPorts, extra...)
				}
			}
		}
	}
	if c.Node.TunnelExitEnabled && c.Node.TunnelListenPort > 0 {
		p := int(c.Node.TunnelListenPort)
		switch c.Node.TunnelProtocol {
		case "plain_udp", "dtls_udp", "random_udp", "tls_h3":
			udpPorts = append(udpPorts, p)
		default:
			tcpPorts = append(tcpPorts, p)
		}
	}
	for p := range e.challengeServers {
		if p > 0 {
			tcpPorts = append(tcpPorts, int(p))
		}
	}
	return firewallSpec{
		enabled: true,
		tcp:     compressPorts(tcpPorts),
		udp:     compressPorts(udpPorts),
	}
}
