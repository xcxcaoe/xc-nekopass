package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/tlsinbound"
	"google.golang.org/protobuf/proto"
)

const (
	defaultTargetProbeInterval = 60 * time.Second
	defaultTargetProbeTimeout  = 2800 * time.Millisecond
	targetHealthResendInterval = 25 * time.Second
	maxTargetProbeConcurrency  = 4
	maxQueuedTargetChecks      = 32
	maxTargetsPerCheckRequest  = 32
)

type targetRuleSpec struct {
	ruleID    int64
	protocol  string
	sharedSNI bool
	sni       string
	targets   []string
}

type targetHealthMonitor struct {
	engine        *Engine
	mu            sync.Mutex
	rules         map[int64]*targetRuleSpec
	results       map[int64]map[string]*pb.TargetHealth
	pendingChecks map[string]struct{}
	completed     []*pb.TargetCheckResponse
	dirty         bool
	lastReported  time.Time
	probeInterval time.Duration
	probeTimeout  time.Duration
	probeFn       func(ctx context.Context, protocol string, sharedSNI bool, target string) *pb.TargetHealth
	wakeLoop      chan struct{}
	wakeSession   chan struct{}
	ctx           context.Context
	cancel        context.CancelFunc
	startOnce     sync.Once
	started       bool
	done          chan struct{}
	sem           chan struct{}
	wg            sync.WaitGroup
}

func newTargetHealthMonitor(e *Engine) *targetHealthMonitor {
	ctx, cancel := context.WithCancel(context.Background())
	m := &targetHealthMonitor{
		engine:        e,
		rules:         map[int64]*targetRuleSpec{},
		results:       map[int64]map[string]*pb.TargetHealth{},
		pendingChecks: map[string]struct{}{},
		probeInterval: defaultTargetProbeInterval,
		probeTimeout:  defaultTargetProbeTimeout,
		wakeLoop:      make(chan struct{}, 1),
		wakeSession:   make(chan struct{}, 1),
		ctx:           ctx,
		cancel:        cancel,
		done:          make(chan struct{}),
		sem:           make(chan struct{}, maxTargetProbeConcurrency),
	}
	return m
}

func (m *targetHealthMonitor) start(parent context.Context) {
	if m == nil {
		return
	}
	m.startOnce.Do(func() {
		m.mu.Lock()
		m.started = true
		hasRules := len(m.rules) > 0
		m.mu.Unlock()
		if parent != nil {
			context.AfterFunc(parent, m.cancel)
		}
		go m.run()
		if hasRules {
			m.signalLoop()
		}
	})
}

func (m *targetHealthMonitor) close() {
	if m == nil {
		return
	}
	m.cancel()
	m.mu.Lock()
	wasStarted := m.started
	m.mu.Unlock()
	if wasStarted {
		<-m.done
	}
	m.wg.Wait()
}

func (m *targetHealthMonitor) signalLoop() {
	select {
	case m.wakeLoop <- struct{}{}:
	default:
	}
}

func (m *targetHealthMonitor) signalSession() {
	select {
	case m.wakeSession <- struct{}{}:
	default:
	}
}

func (m *targetHealthMonitor) updateRules(specs map[int64]*targetRuleSpec) {
	if m == nil {
		return
	}
	m.mu.Lock()
	needProbe := false
	for id := range m.rules {
		if specs[id] == nil {
			delete(m.rules, id)
			delete(m.results, id)
			m.dirty = true
		}
	}
	for id, spec := range specs {
		old := m.rules[id]
		if old == nil || old.protocol != spec.protocol || old.sharedSNI != spec.sharedSNI || old.sni != spec.sni || !slices.Equal(old.targets, spec.targets) {
			needProbe = true
		}
		m.rules[id] = spec
		if existing := m.results[id]; existing != nil {
			allowed := make(map[string]bool, len(spec.targets))
			for _, t := range spec.targets {
				allowed[t] = true
			}
			for t := range existing {
				if !allowed[t] {
					delete(existing, t)
					m.dirty = true
				}
			}
		}
	}
	m.mu.Unlock()
	if needProbe {
		m.signalLoop()
	}
}

func (m *targetHealthMonitor) enqueueChecks(checks []*pb.TargetCheckRequest) {
	if m == nil || len(checks) == 0 {
		return
	}
	for _, req := range checks {
		if req == nil || req.RequestId == "" || len(req.Targets) == 0 {
			continue
		}
		m.mu.Lock()
		if len(m.pendingChecks) >= maxQueuedTargetChecks {
			m.mu.Unlock()
			continue
		}
		if _, exists := m.pendingChecks[req.RequestId]; exists {
			m.mu.Unlock()
			continue
		}
		m.pendingChecks[req.RequestId] = struct{}{}
		cloned := proto.Clone(req).(*pb.TargetCheckRequest)
		m.mu.Unlock()

		m.wg.Add(1)
		go func(r *pb.TargetCheckRequest) {
			defer m.wg.Done()
			defer func() {
				m.mu.Lock()
				delete(m.pendingChecks, r.RequestId)
				m.mu.Unlock()
			}()
			targets := r.Targets
			if len(targets) > maxTargetsPerCheckRequest {
				targets = targets[:maxTargetsPerCheckRequest]
			}
			results := make([]*pb.TargetHealth, len(targets))
			var inner sync.WaitGroup
			for idx, target := range targets {
				inner.Add(1)
				go func(i int, tgt string) {
					defer inner.Done()
					results[i] = m.runProbe(m.ctx, r.Protocol, r.SharedSni, r.Sni, tgt)
				}(idx, target)
			}
			inner.Wait()
			if m.ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			if r.RuleId > 0 {
				if spec := m.rules[r.RuleId]; spec != nil {
					if m.results[r.RuleId] == nil {
						m.results[r.RuleId] = map[string]*pb.TargetHealth{}
					}
					for _, item := range results {
						if item != nil && slices.Contains(spec.targets, item.Target) {
							m.results[r.RuleId][item.Target] = proto.Clone(item).(*pb.TargetHealth)
						}
					}
					m.dirty = true
				}
			}
			m.completed = append(m.completed, &pb.TargetCheckResponse{
				RequestId: r.RequestId,
				RuleId:    r.RuleId,
				Targets:   results,
			})
			m.mu.Unlock()
			m.signalSession()
		}(cloned)
	}
}

func (m *targetHealthMonitor) recordDialResult(ruleID int64, protocol string, sharedSNI bool, target string, latency time.Duration, err error) {
	if m == nil || ruleID <= 0 || target == "" {
		return
	}
	// Connected UDP dial succeeds synchronously without sending packets; do not
	// overwrite a UDP target to "ok" solely because net.Dial("udp") succeeded.
	if protocol == "udp" && err == nil {
		return
	}
	now := time.Now().Unix()
	var health *pb.TargetHealth
	if err == nil {
		ms := int32(latency.Milliseconds())
		if ms < 1 {
			ms = 1
		}
		health = &pb.TargetHealth{
			Target:      target,
			Status:      "ok",
			ErrorCode:   "ok",
			LatencyMs:   ms,
			CheckedUnix: now,
		}
	} else {
		code, msg := classifyTargetDialError(err, protocol, sharedSNI)
		health = &pb.TargetHealth{
			Target:       target,
			Status:       "error",
			ErrorCode:    code,
			ErrorMessage: msg,
			CheckedUnix:  now,
		}
	}
	m.mu.Lock()
	spec := m.rules[ruleID]
	if spec == nil || !slices.Contains(spec.targets, target) {
		m.mu.Unlock()
		return
	}
	if m.results[ruleID] == nil {
		m.results[ruleID] = map[string]*pb.TargetHealth{}
	}
	prev := m.results[ruleID][target]
	statusChanged := prev == nil || prev.Status != health.Status || prev.ErrorCode != health.ErrorCode
	m.results[ruleID][target] = health
	if statusChanged {
		m.dirty = true
	}
	m.mu.Unlock()
	if statusChanged {
		m.signalSession()
	}
}

func (m *targetHealthMonitor) report() ([]*pb.RuleTargetHealth, []*pb.TargetCheckResponse) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var checks []*pb.TargetCheckResponse
	if len(m.completed) > 0 {
		checks = m.completed
		m.completed = nil
	}
	now := time.Now()
	if !m.dirty && !m.lastReported.IsZero() && now.Sub(m.lastReported) < targetHealthResendInterval {
		return nil, checks
	}
	if len(m.results) == 0 && !m.dirty {
		return nil, checks
	}
	m.dirty = false
	m.lastReported = now
	ruleIDs := make([]int64, 0, len(m.results))
	for id, targets := range m.results {
		if len(targets) > 0 {
			ruleIDs = append(ruleIDs, id)
		}
	}
	sort.Slice(ruleIDs, func(i, j int) bool { return ruleIDs[i] < ruleIDs[j] })
	out := make([]*pb.RuleTargetHealth, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		spec := m.rules[id]
		if spec == nil {
			continue
		}
		byTarget := m.results[id]
		items := make([]*pb.TargetHealth, 0, len(spec.targets))
		for _, t := range spec.targets {
			if h := byTarget[t]; h != nil {
				items = append(items, proto.Clone(h).(*pb.TargetHealth))
			}
		}
		if len(items) > 0 {
			out = append(out, &pb.RuleTargetHealth{RuleId: id, Targets: items})
		}
	}
	return out, checks
}

func (m *targetHealthMonitor) run() {
	defer close(m.done)
	for {
		interval := m.probeInterval
		if interval <= 0 {
			interval = defaultTargetProbeInterval
		}
		timer := time.NewTimer(interval)
		select {
		case <-m.ctx.Done():
			timer.Stop()
			return
		case <-m.wakeLoop:
			timer.Stop()
		case <-timer.C:
		}
		m.probeAll()
	}
}

func (m *targetHealthMonitor) probeAll() {
	type probeKey struct {
		protocol  string
		sharedSNI bool
		sni       string
		target    string
	}
	m.mu.Lock()
	specs := make([]*targetRuleSpec, 0, len(m.rules))
	for _, s := range m.rules {
		cp := &targetRuleSpec{
			ruleID:    s.ruleID,
			protocol:  s.protocol,
			sharedSNI: s.sharedSNI,
			sni:       s.sni,
			targets:   append([]string(nil), s.targets...),
		}
		specs = append(specs, cp)
	}
	m.mu.Unlock()
	if len(specs) == 0 {
		return
	}
	unique := map[probeKey]*pb.TargetHealth{}
	keys := make([]probeKey, 0)
	for _, s := range specs {
		for _, tgt := range s.targets {
			k := probeKey{protocol: s.protocol, sharedSNI: s.sharedSNI, sni: s.sni, target: tgt}
			if _, ok := unique[k]; !ok {
				unique[k] = nil
				keys = append(keys, k)
			}
		}
	}
	var resMu sync.Mutex
	var wg sync.WaitGroup
	for _, k := range keys {
		if m.ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(key probeKey) {
			defer wg.Done()
			h := m.runProbe(m.ctx, key.protocol, key.sharedSNI, key.sni, key.target)
			resMu.Lock()
			unique[key] = h
			resMu.Unlock()
		}(k)
	}
	wg.Wait()
	if m.ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	changed := false
	for _, s := range specs {
		currentSpec := m.rules[s.ruleID]
		if currentSpec == nil {
			continue
		}
		if m.results[s.ruleID] == nil {
			m.results[s.ruleID] = map[string]*pb.TargetHealth{}
		}
		for _, tgt := range s.targets {
			if !slices.Contains(currentSpec.targets, tgt) {
				continue
			}
			h := unique[probeKey{protocol: s.protocol, sharedSNI: s.sharedSNI, sni: s.sni, target: tgt}]
			if h == nil {
				continue
			}
			prev := m.results[s.ruleID][tgt]
			if prev == nil || prev.Status != h.Status || prev.ErrorCode != h.ErrorCode || prev.LatencyMs != h.LatencyMs || prev.TlsWarning != h.TlsWarning {
				changed = true
			}
			m.results[s.ruleID][tgt] = proto.Clone(h).(*pb.TargetHealth)
		}
	}
	if changed {
		m.dirty = true
	}
	m.mu.Unlock()
}

func (m *targetHealthMonitor) runProbe(ctx context.Context, protocol string, sharedSNI bool, sni string, target string) *pb.TargetHealth {
	select {
	case m.sem <- struct{}{}:
		defer func() { <-m.sem }()
	case <-ctx.Done():
		return &pb.TargetHealth{Target: target, Status: "unknown", ErrorCode: "canceled", CheckedUnix: time.Now().Unix()}
	}
	if m.probeFn != nil {
		return m.probeFn(ctx, protocol, sharedSNI, target)
	}
	return m.engine.probeTargetWithSNI(ctx, protocol, sharedSNI, sni, target, m.probeTimeout)
}

func (e *Engine) probeTarget(ctx context.Context, protocol string, sharedSNI bool, target string, timeout time.Duration) *pb.TargetHealth {
	return e.probeTargetWithSNI(ctx, protocol, sharedSNI, "", target, timeout)
}

func (e *Engine) probeTargetWithSNI(ctx context.Context, protocol string, sharedSNI bool, sni string, target string, timeout time.Duration) *pb.TargetHealth {
	now := time.Now().Unix()
	if protocol == "" {
		protocol = "tcp"
	}
	if timeout <= 0 {
		timeout = defaultTargetProbeTimeout
	}
	host, startPort, _, isRange, err := tlsinbound.ParseTargetPortRange(target)
	if err != nil || host == "" || (isRange && protocol != "udp") {
		return &pb.TargetHealth{
			Target:       target,
			Status:       "error",
			ErrorCode:    "invalid",
			ErrorMessage: "目标地址格式无效",
			CheckedUnix:  now,
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var addrs []netip.Addr
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		addrs = []netip.Addr{ip.Unmap()}
	} else {
		var resolved []netip.Addr
		var lookupErr error
		if e.dnsCache != nil {
			resolved, lookupErr = e.dnsCache.Resolve(probeCtx, host, false)
		} else {
			resolved, lookupErr = net.DefaultResolver.LookupNetIP(probeCtx, "ip", host)
		}
		if lookupErr != nil || len(resolved) == 0 {
			return &pb.TargetHealth{
				Target:       target,
				Status:       "error",
				ErrorCode:    "dns_failed",
				ErrorMessage: "域名无法解析（DNS 失联或记录不存在）",
				CheckedUnix:  time.Now().Unix(),
			}
		}
		for _, a := range resolved {
			addrs = append(addrs, a.Unmap())
		}
	}

	policy := e.targetPolicy.Load()
	allowed := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if policy != nil && policy.Denied(a) {
			continue
		}
		allowed = append(allowed, a)
	}
	if len(allowed) == 0 {
		return &pb.TargetHealth{
			Target:       target,
			Status:       "error",
			ErrorCode:    "policy_denied",
			ErrorMessage: "目标 IP 位于管理员禁止的网段",
			CheckedUnix:  time.Now().Unix(),
		}
	}
	if len(allowed) > 2 {
		allowed = allowed[:2]
	}

	portStr := strconv.Itoa(startPort)
	if protocol == "udp" {
		return e.probeUDPTarget(probeCtx, target, allowed, portStr, sharedSNI)
	}
	return e.probeTCPTarget(probeCtx, target, allowed, portStr, sharedSNI, sni)
}

func attemptContext(ctx context.Context, remainingAddrs int) (context.Context, context.CancelFunc) {
	if remainingAddrs <= 1 {
		return ctx, func() {}
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithTimeout(ctx, 1800*time.Millisecond)
	}
	rem := time.Until(deadline)
	if rem <= 400*time.Millisecond {
		return ctx, func() {}
	}
	slice := time.Duration(float64(rem) * 0.6)
	if slice < 400*time.Millisecond {
		slice = 400 * time.Millisecond
	}
	return context.WithTimeout(ctx, slice)
}

func inspectOriginTLSCert(ctx context.Context, conn net.Conn, sni string) (warning string, subject string) {
	if conn == nil || sni == "" {
		return "", ""
	}
	hCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tc := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err := tc.HandshakeContext(hCtx); err != nil {
		return "", ""
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", ""
	}
	leaf := certs[0]
	subject = strings.TrimSpace(leaf.Subject.CommonName)
	if subject == "" && len(leaf.DNSNames) > 0 {
		subject = leaf.DNSNames[0]
	}
	if len(subject) > 120 {
		subject = subject[:120]
	}

	now := time.Now()
	if now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return "expired", subject
	}
	inters := x509.NewCertPool()
	for _, c := range certs[1:] {
		inters.AddCert(c)
	}
	_, verifyErr := leaf.Verify(x509.VerifyOptions{
		DNSName:       sni,
		Intermediates: inters,
		CurrentTime:   now,
	})
	if verifyErr == nil {
		return "", subject
	}
	selfSigned := bytes.Equal(leaf.RawIssuer, leaf.RawSubject)
	hostErr := leaf.VerifyHostname(sni)
	switch {
	case selfSigned && hostErr != nil:
		return "self_signed_mismatch", subject
	case selfSigned:
		return "self_signed", subject
	case hostErr != nil:
		return "hostname_mismatch", subject
	default:
		return "untrusted_ca", subject
	}
}

func (e *Engine) probeTCPTarget(ctx context.Context, target string, addrs []netip.Addr, portStr string, sharedSNI bool, sni string) *pb.TargetHealth {
	var bestErr error
	for idx, addr := range addrs {
		if ctx.Err() != nil {
			break
		}
		attemptCtx, cancelAttempt := attemptContext(ctx, len(addrs)-idx)
		start := time.Now()
		conn, err := e.dialTarget(attemptCtx, "tcp", net.JoinHostPort(addr.String(), portStr))
		cancelAttempt()
		if err == nil {
			ms := int32(time.Since(start).Milliseconds())
			if ms < 1 {
				ms = 1
			}
			var tlsWarn, certSubj string
			if sharedSNI && sni != "" {
				tlsWarn, certSubj = inspectOriginTLSCert(ctx, conn, sni)
			}
			_ = conn.Close()
			return &pb.TargetHealth{
				Target:         target,
				Status:         "ok",
				ErrorCode:      "ok",
				LatencyMs:      ms,
				CheckedUnix:    time.Now().Unix(),
				TlsWarning:     tlsWarn,
				TlsCertSubject: certSubj,
			}
		}
		if bestErr == nil || isPortRefusedError(err) {
			bestErr = err
		}
	}
	code, msg := classifyTargetDialError(bestErr, "tcp", false)
	return &pb.TargetHealth{
		Target:       target,
		Status:       "error",
		ErrorCode:    code,
		ErrorMessage: msg,
		CheckedUnix:  time.Now().Unix(),
	}
}

// buildQUICVersionNegotiationProbe constructs an RFC 9000 compliant 1200-byte
// long-header packet with a GREASE version (0x0a0a0a0a) so any live QUIC/Hysteria2/TUIC
// server immediately replies with a stateless Version Negotiation packet without
// allocating server state or polluting authentication logs.
func buildQUICVersionNegotiationProbe() []byte {
	pkt := make([]byte, 1200)
	pkt[0] = 0xc0
	pkt[1], pkt[2], pkt[3], pkt[4] = 0x0a, 0x0a, 0x0a, 0x0a
	pkt[5] = 8
	_, _ = rand.Read(pkt[6:14])
	pkt[14] = 8
	_, _ = rand.Read(pkt[15:23])
	return pkt
}

func (e *Engine) probeUDPTarget(ctx context.Context, target string, addrs []netip.Addr, portStr string, sharedSNI bool) *pb.TargetHealth {
	probePkt := buildQUICVersionNegotiationProbe()
	var bestErr error
	sawSilentTimeout := false
	buf := make([]byte, 2048)

	for idx, addr := range addrs {
		if ctx.Err() != nil {
			break
		}
		attemptCtx, cancelAttempt := attemptContext(ctx, len(addrs)-idx)
		conn, err := e.dialTarget(attemptCtx, "udp", net.JoinHostPort(addr.String(), portStr))
		if err != nil {
			cancelAttempt()
			if bestErr == nil || isPortRefusedError(err) {
				bestErr = err
			}
			continue
		}
		deadline, ok := attemptCtx.Deadline()
		if !ok {
			deadline = time.Now().Add(defaultTargetProbeTimeout)
		}
		_ = conn.SetDeadline(deadline)
		start := time.Now()
		_, werr := conn.Write(probePkt)
		if werr != nil {
			_ = conn.Close()
			cancelAttempt()
			if bestErr == nil || isPortRefusedError(werr) {
				bestErr = werr
			}
			continue
		}
		n, rerr := conn.Read(buf)
		_ = conn.Close()
		cancelAttempt()
		if rerr == nil && n > 0 {
			ms := int32(time.Since(start).Milliseconds())
			if ms < 1 {
				ms = 1
			}
			return &pb.TargetHealth{
				Target:      target,
				Status:      "ok",
				ErrorCode:   "ok",
				LatencyMs:   ms,
				CheckedUnix: time.Now().Unix(),
			}
		}
		if rerr != nil {
			if isPortRefusedError(rerr) {
				bestErr = rerr
				break
			}
			if isTimeoutError(rerr) {
				sawSilentTimeout = true
			}
			if bestErr == nil {
				bestErr = rerr
			}
		}
	}

	if bestErr != nil && isPortRefusedError(bestErr) {
		return &pb.TargetHealth{
			Target:       target,
			Status:       "error",
			ErrorCode:    "port_refused",
			ErrorMessage: "UDP 端口拒绝连接（目标端口未监听或服务未启动）",
			CheckedUnix:  time.Now().Unix(),
		}
	}
	if sawSilentTimeout && !sharedSNI {
		return &pb.TargetHealth{
			Target:       target,
			Status:       "unknown",
			ErrorCode:    "udp_silent",
			ErrorMessage: "DNS 解析正常 · 未收到端口拒绝或回包（静默 UDP 协议无法仅凭发包确认应用存活）",
			CheckedUnix:  time.Now().Unix(),
		}
	}
	code, msg := classifyTargetDialError(bestErr, "udp", sharedSNI)
	return &pb.TargetHealth{
		Target:       target,
		Status:       "error",
		ErrorCode:    code,
		ErrorMessage: msg,
		CheckedUnix:  time.Now().Unix(),
	}
}

func isPortRefusedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "connection refused") || strings.Contains(lower, "actively refused")
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded")
}

func classifyTargetDialError(err error, protocol string, sharedSNI bool) (string, string) {
	if err == nil {
		return "dial_failed", "连接目标失败"
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "network policy") || strings.Contains(lower, "rejected by administrator") {
		return "policy_denied", "目标 IP 位于管理员禁止的网段"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) || strings.Contains(lower, "no such host") {
		return "dns_failed", "域名无法解析（DNS 失联或记录不存在）"
	}
	if isPortRefusedError(err) {
		if protocol == "udp" {
			return "port_refused", "UDP 端口拒绝连接（目标端口未监听或服务未启动）"
		}
		return "port_refused", "端口拒绝连接（目标端口未开放或服务未启动）"
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) || strings.Contains(lower, "no route to host") || strings.Contains(lower, "unreachable") {
		return "unreachable", "网络或主机不可达"
	}
	if isTimeoutError(err) {
		if protocol == "udp" && sharedSNI {
			return "timeout", "QUIC 握手无响应（端口不通、目标失联或防火墙丢包）"
		}
		return "timeout", "连接超时（目标失联或防火墙拦截丢包）"
	}
	return "dial_failed", "连接目标失败"
}

func (e *Engine) bindTargetHealth(runtime *ruleRuntime, r *pb.Rule) {
	if e.targetHealth == nil || runtime == nil || r == nil || r.EgressNodeId != 0 || r.EgressGroupId != 0 {
		return
	}
	ruleID := r.Id
	protoName := r.Protocol
	if protoName == "" {
		protoName = "tcp"
	}
	sharedSNI := r.TlsInboundId != 0 || len(r.SniNames) > 0
	runtime.onDialResult = func(target string, latency time.Duration, err error) {
		e.targetHealth.recordDialResult(ruleID, protoName, sharedSNI, target, latency, err)
	}
}

func (e *Engine) collectTargetRuleSpecsLocked(c *pb.ControlMessage) map[int64]*targetRuleSpec {
	specs := map[int64]*targetRuleSpec{}
	nodeEnabled := c.Node == nil || c.Node.Enabled
	if !nodeEnabled {
		return specs
	}
	for _, r := range c.Rules {
		if !r.Enabled || r.EgressNodeId != 0 || r.EgressGroupId != 0 {
			continue
		}
		if a := e.users[r.UserId]; a == nil || !a.valid() {
			continue
		}
		targets := append([]string(nil), r.Targets...)
		if len(targets) == 0 && r.TargetHost != "" && r.TargetPort > 0 {
			targets = []string{net.JoinHostPort(r.TargetHost, strconv.Itoa(int(r.TargetPort)))}
		}
		if len(targets) == 0 {
			continue
		}
		protoName := r.Protocol
		if protoName == "" {
			protoName = "tcp"
		}
		sni := ""
		if len(r.SniNames) > 0 {
			sni = r.SniNames[0]
		}
		specs[r.Id] = &targetRuleSpec{
			ruleID:    r.Id,
			protocol:  protoName,
			sharedSNI: r.TlsInboundId != 0 || len(r.SniNames) > 0,
			sni:       sni,
			targets:   targets,
		}
	}
	if c.Node != nil && c.Node.TunnelExitEnabled {
		now := time.Now().Unix()
		for _, er := range c.EgressRules {
			if er == nil || er.RuleId <= 0 || len(er.Targets) == 0 {
				continue
			}
			if er.ExpiresUnix != 0 && now >= er.ExpiresUnix {
				continue
			}
			if specs[er.RuleId] != nil {
				continue
			}
			protoName := er.Protocol
			if protoName == "" {
				protoName = "tcp"
			}
			specs[er.RuleId] = &targetRuleSpec{
				ruleID:    er.RuleId,
				protocol:  protoName,
				sharedSNI: er.SharedSni,
				sni:       er.Sni,
				targets:   append([]string(nil), er.Targets...),
			}
		}
	}
	return specs
}

func (e *Engine) wakeControl() <-chan struct{} {
	if e.targetHealth == nil {
		return nil
	}
	return e.targetHealth.wakeSession
}

func (e *Engine) startTargetHealth(ctx context.Context) {
	if e.targetHealth != nil {
		e.targetHealth.start(ctx)
	}
}
