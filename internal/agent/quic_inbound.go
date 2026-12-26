package agent

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/tlsinbound"
)

const (
	maxQUICPendingHandshakes = 256
	maxQUICPendingPerPeer    = 16
	maxQUICPendingPackets    = 4
	maxQUICPendingBytes      = 8 * 1024
	quicPendingTTL           = 3 * time.Second
	maxQUICSessionSCIDs      = 4
	quicSessionQueueSize     = 256
)

type quicInboundRoute struct {
	rule    *pb.Rule
	runtime *ruleRuntime
	account *Account
	count   *atomic.Int64
	ctx     context.Context
	cancel  context.CancelFunc
}

type quicInboundSnapshot struct {
	config   *pb.SharedTLSInbound
	names    map[string]*quicInboundRoute
	routes   map[int64]*quicInboundRoute
	claimed  map[string]bool
	obfsMode string
	obfs     *tlsinbound.SalamanderObfuscator
}

type quicPeerKey struct {
	port   int
	source netip.AddrPort
}

type quicReplyTarget struct {
	conn   *net.UDPConn
	source netip.AddrPort
}

type quicPendingHandshake struct {
	created   time.Time
	peerIP    string
	obfs      *tlsinbound.SalamanderObfuscator
	cryptoBuf tlsinbound.QUICCryptoBuffer
	packets   [][]byte
	bytes     int
}

type quicSession struct {
	listener     *quicInboundListener
	route        *quicInboundRoute
	obfs         *tlsinbound.SalamanderObfuscator
	peerAddr     netip.Addr
	peerIP       string
	activePort   int
	activeSource netip.AddrPort
	reply        atomic.Pointer[quicReplyTarget]
	scids        []string
	rate         int64
	queue        chan udpPacket
	ctx          context.Context
	cancel       context.CancelFunc
	activeFlag   atomic.Int32
}

type quicInboundListener struct {
	listenHost string
	hopSpec    string
	conns      map[int]*net.UDPConn
	closeOnce  sync.Once
	ctx        context.Context
	cancel     context.CancelFunc
	snapshot   atomic.Pointer[quicInboundSnapshot]
	guard      *probeGuard

	mu           sync.RWMutex
	sessions     map[quicPeerKey]*quicSession
	dcids        map[string]*quicSession
	dcidLens     map[int]int
	pending      map[quicPeerKey]*quicPendingHandshake
	pendingPeers map[string]int
}

func (l *quicInboundListener) closeAllConns() {
	l.closeOnce.Do(func() {
		for _, conn := range l.conns {
			_ = conn.Close()
		}
		l.mu.Lock()
		for _, s := range l.sessions {
			s.cancel()
		}
		l.mu.Unlock()
	})
}

func (l *quicInboundListener) registerSessionSCID(s *quicSession, cid string) {
	if len(cid) < 4 || len(cid) > 20 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if s.ctx.Err() != nil {
		return
	}
	for _, existing := range s.scids {
		if existing == cid {
			return
		}
	}
	if len(s.scids) >= maxQUICSessionSCIDs {
		return
	}
	if prev := l.dcids[cid]; prev != nil && prev != s {
		return
	}
	l.dcids[cid] = s
	l.dcidLens[len(cid)]++
	s.scids = append(s.scids, cid)
}

// Called with Engine.mu held. Opens a shared UDP/QUIC SNI passthrough listener
// (plus any configured user-space QUIC hopping ports) only on SharedTLSInbounds
// that actually have at least one enabled UDP rule assigned.
func (e *Engine) configureQUICInbounds(c *pb.ControlMessage, restart bool) []string {
	if e.quicInbounds == nil {
		e.quicInbounds = map[int64]*quicInboundListener{}
	}
	var errs []string

	hasUDPRule := map[int64]bool{}
	for _, rule := range c.Rules {
		if rule.TlsInboundId != 0 && rule.Protocol == "udp" && rule.Enabled {
			hasUDPRule[rule.TlsInboundId] = true
		}
	}

	wanted := map[int64]*pb.SharedTLSInbound{}
	wantedHop := map[int64]string{}
	wantedPorts := map[int64][]int{}
	if c.Node != nil && c.Node.Enabled {
		for _, cfg := range c.Node.TlsInbounds {
			if cfg.Enabled && cfg.Passthrough && hasUDPRule[cfg.Id] {
				extra, norm, err := tlsinbound.ParseQUICHopPorts(cfg.QuicHopPorts, int(cfg.Port))
				if err != nil {
					errs = append(errs, fmt.Sprintf("QUIC inbound %d: %v", cfg.Id, err))
					continue
				}
				wanted[cfg.Id] = cfg
				wantedHop[cfg.Id] = norm
				ports := make([]int, 0, 1+len(extra))
				ports = append(ports, int(cfg.Port))
				ports = append(ports, extra...)
				wantedPorts[cfg.Id] = ports
			}
		}
	}

	for id, l := range e.quicInbounds {
		cfg := wanted[id]
		old := l.snapshot.Load()
		if cfg == nil || old.config.Port != cfg.Port || l.listenHost != c.Node.ListenHost || l.hopSpec != wantedHop[id] {
			l.cancel()
			l.closeAllConns()
			for _, r := range old.routes {
				r.cancel()
			}
			delete(e.quicInbounds, id)
		}
	}

	for id, cfg := range wanted {
		l := e.quicInbounds[id]
		var old *quicInboundSnapshot
		if l != nil {
			old = l.snapshot.Load()
		}
		obfsMode := cfg.QuicObfsMode
		if obfsMode == "" {
			obfsMode = "off"
		}
		var obfs *tlsinbound.SalamanderObfuscator
		if obfsMode == "compat" || obfsMode == "required" {
			var obfsErr error
			obfs, obfsErr = tlsinbound.NewSalamanderObfuscator([]byte(cfg.QuicObfsKey))
			if obfsErr != nil {
				errs = append(errs, fmt.Sprintf("QUIC inbound %d: invalid obfs key", id))
				continue
			}
		} else {
			obfsMode = "off"
		}
		snapshot := &quicInboundSnapshot{
			config:   cfg,
			names:    map[string]*quicInboundRoute{},
			routes:   map[int64]*quicInboundRoute{},
			claimed:  map[string]bool{},
			obfsMode: obfsMode,
			obfs:     obfs,
		}
		for _, rule := range c.Rules {
			if rule.TlsInboundId == id && rule.Protocol == "udp" {
				for _, name := range rule.SniNames {
					snapshot.claimed[name] = true
				}
			}
			if rule.TlsInboundId != id || !rule.Enabled || rule.Protocol != "udp" || e.users[rule.UserId] == nil || !e.users[rule.UserId].valid() {
				continue
			}
			names, err := tlsinbound.Names(rule.SniNames)
			if err != nil {
				errs = append(errs, fmt.Sprintf("QUIC rule %d: invalid SNI", rule.Id))
				continue
			}
			allow := tlsinbound.Config{AllowedSNI: cfg.AllowedSni}
			valid := true
			for _, name := range names {
				if !allow.Allows(name) || snapshot.names[name] != nil {
					valid = false
				}
			}
			if !valid {
				errs = append(errs, fmt.Sprintf("QUIC rule %d: SNI unavailable", rule.Id))
				continue
			}
			var route *quicInboundRoute
			if old != nil && !restart {
				route = old.routes[rule.Id]
				if route != nil && (route.account != e.users[rule.UserId] || !sameRuntimeRule(route.rule, rule)) {
					route = nil
				}
			}
			if route == nil {
				ctx, cancel := context.WithCancel(context.Background())
				runtime := newRuleRuntime(rule)
				runtime.configureNode(e.nodeConfiguration())
				runtime.egress = e.egress
				runtime.h2 = e.h2
				runtime.dialTarget = e.dialTarget
				e.bindTargetHealth(runtime, rule)
				count := e.counters[rule.Id]
				if count == nil {
					count = &atomic.Int64{}
					e.counters[rule.Id] = count
				}
				route = &quicInboundRoute{
					rule:    rule,
					runtime: runtime,
					account: e.users[rule.UserId],
					count:   count,
					ctx:     ctx,
					cancel:  cancel,
				}
			}
			route.runtime.group.Store(rule)
			snapshot.routes[rule.Id] = route
			for _, name := range names {
				snapshot.names[name] = route
			}
		}

		if old != nil {
			for rid, r := range old.routes {
				if snapshot.routes[rid] != r {
					r.cancel()
				}
			}
		}

		if l == nil {
			ports := wantedPorts[id]
			conns := make(map[int]*net.UDPConn, len(ports))
			var bindErr error
			for _, p := range ports {
				addrStr := net.JoinHostPort(c.Node.ListenHost, strconv.Itoa(p))
				udpAddr, err := net.ResolveUDPAddr("udp", addrStr)
				if err != nil {
					bindErr = fmt.Errorf("port %d: %w", p, err)
					break
				}
				conn, err := net.ListenUDP("udp", udpAddr)
				if err != nil {
					bindErr = fmt.Errorf("port %d: %w", p, err)
					break
				}
				_ = conn.SetReadBuffer(4 << 20)
				_ = conn.SetWriteBuffer(4 << 20)
				conns[p] = conn
			}
			if bindErr != nil {
				for _, conn := range conns {
					_ = conn.Close()
				}
				for _, r := range snapshot.routes {
					r.cancel()
				}
				errs = append(errs, fmt.Sprintf("QUIC inbound %d: %v", id, bindErr))
				continue
			}
			ctx, cancel := context.WithCancel(context.Background())
			guard := newProbeGuard(int(cfg.ProbeBanThreshold), int(cfg.ProbeBanSeconds))
			if guard == nil {
				guard = &probeGuard{entries: map[string]*probeGuardEntry{}}
			}
			l = &quicInboundListener{
				listenHost:   c.Node.ListenHost,
				hopSpec:      wantedHop[id],
				conns:        conns,
				ctx:          ctx,
				cancel:       cancel,
				guard:        guard,
				sessions:     map[quicPeerKey]*quicSession{},
				dcids:        map[string]*quicSession{},
				dcidLens:     map[int]int{},
				pending:      map[quicPeerKey]*quicPendingHandshake{},
				pendingPeers: map[string]int{},
			}
			e.quicInbounds[id] = l
			l.snapshot.Store(snapshot)
			for p, conn := range conns {
				e.wg.Add(1)
				go e.readQUICPort(l, p, conn)
			}
		} else {
			if l.guard != nil {
				l.guard.update(int(cfg.ProbeBanThreshold), int(cfg.ProbeBanSeconds))
			}
			l.snapshot.Store(snapshot)
		}
	}
	return errs
}

func (l *quicInboundListener) dropPendingLocked(key quicPeerKey) {
	p := l.pending[key]
	if p == nil {
		return
	}
	delete(l.pending, key)
	l.pendingPeers[p.peerIP]--
	if l.pendingPeers[p.peerIP] <= 0 {
		delete(l.pendingPeers, p.peerIP)
	}
}

func (l *quicInboundListener) prunePendingLocked(now time.Time) {
	for k, p := range l.pending {
		if now.Sub(p.created) > quicPendingTTL {
			l.dropPendingLocked(k)
		}
	}
}

// lookupMigratedSessionLocked matches a QUIC 1-RTT Short Header packet carrying an
// active server-assigned Destination Connection ID from the same client IP, allowing
// seamless Hysteria2 port hopping across ports and NAT source-port changes without
// exposing any unauthenticated probe response.
func (l *quicInboundListener) lookupMigratedSessionLocked(pkt []byte, port int, conn *net.UDPConn, source netip.AddrPort, expectObfs bool) *quicSession {
	// QUIC Short Header (1-RTT): header form bit (0x80) == 0, fixed bit (0x40) == 1.
	if len(pkt) < 5 || pkt[0]&0xc0 != 0x40 || len(l.dcidLens) == 0 {
		return nil
	}
	for cidLen := range l.dcidLens {
		if 1+cidLen > len(pkt) {
			continue
		}
		cand := l.dcids[string(pkt[1:1+cidLen])]
		if cand == nil || cand.ctx.Err() != nil {
			continue
		}
		if (cand.obfs != nil) != expectObfs {
			continue
		}
		// Require same client IP to prevent cross-peer session hijacking while
		// fully supporting port hopping and NAT source-port rebinding.
		if cand.peerAddr != source.Addr() {
			continue
		}
		oldKey := quicPeerKey{port: cand.activePort, source: cand.activeSource}
		if l.sessions[oldKey] == cand {
			delete(l.sessions, oldKey)
		}
		cand.activePort = port
		cand.activeSource = source
		cand.reply.Store(&quicReplyTarget{conn: conn, source: source})
		l.sessions[quicPeerKey{port: port, source: source}] = cand
		return cand
	}
	return nil
}

func (e *Engine) enqueueQUICPacket(session *quicSession, payload []byte) {
	if session.ctx.Err() != nil {
		return
	}
	charge := udpQueueCharge(len(payload))
	if e.udpQueued.Add(charge) > maxQueuedUDPBytes {
		e.udpQueued.Add(-charge)
		return
	}
	packet := allocUDPPacket(payload)
	select {
	case session.queue <- packet:
		if session.activeFlag.Load() == 0 {
			session.activeFlag.Store(1)
		}
	default:
		freeUDPPacket(packet)
		e.udpQueued.Add(-charge)
	}
}

func (e *Engine) readQUICPort(l *quicInboundListener, port int, conn *net.UDPConn) {
	defer e.wg.Done()
	defer func() {
		if l.ctx.Err() != nil {
			l.closeAllConns()
		}
	}()

	buffer := make([]byte, maxDatagram)
	deobfsBuf := make([]byte, maxDatagram)
	lastPrune := time.Now()
	for {
		n, source, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		raw := buffer[:n]
		source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		key := quicPeerKey{port: port, source: source}

		// Hot fast-path: RLock only, zero heap allocation, zero time.Now() syscall,
		// zero Account mutex lock. Handles >99.9% of steady-state Hysteria2 packets.
		l.mu.RLock()
		if session := l.sessions[key]; session != nil {
			if session.obfs != nil {
				if dn := session.obfs.DeobfuscateTo(raw, deobfsBuf); dn > 0 {
					e.enqueueQUICPacket(session, deobfsBuf[:dn])
				}
			} else {
				e.enqueueQUICPacket(session, raw)
			}
			l.mu.RUnlock()
			continue
		}
		l.mu.RUnlock()

		now := time.Now()
		peerIP := source.Addr().String()
		if l.guard != nil && l.guard.isBanned(peerIP, now) {
			continue
		}

		l.mu.Lock()
		if now.Sub(lastPrune) > time.Second {
			l.prunePendingLocked(now)
			lastPrune = now
		}

		// Re-check under write lock.
		if session := l.sessions[key]; session != nil {
			if session.obfs != nil {
				if dn := session.obfs.DeobfuscateTo(raw, deobfsBuf); dn > 0 {
					e.enqueueQUICPacket(session, deobfsBuf[:dn])
				}
			} else {
				e.enqueueQUICPacket(session, raw)
			}
			l.mu.Unlock()
			continue
		}

		snapshot := l.snapshot.Load()
		var payload []byte
		var usedObfs *tlsinbound.SalamanderObfuscator
		var session *quicSession
		var chunks []tlsinbound.QUICCryptoChunk
		var qErr error

		switch snapshot.obfsMode {
		case "required":
			dn := 0
			if snapshot.obfs != nil {
				dn = snapshot.obfs.DeobfuscateTo(raw, deobfsBuf)
			}
			if dn <= 0 {
				if l.guard != nil {
					l.guard.recordFailure(peerIP, now)
				}
				l.mu.Unlock()
				continue
			}
			payload = deobfsBuf[:dn]
			usedObfs = snapshot.obfs
			session = l.lookupMigratedSessionLocked(payload, port, conn, source, true)
			if session == nil {
				_, chunks, qErr = tlsinbound.ExtractQUICInitialCrypto(payload)
			}
		case "compat":
			// First try plaintext QUIC migration, then Salamander-obfuscated migration.
			session = l.lookupMigratedSessionLocked(raw, port, conn, source, false)
			if session != nil {
				payload = raw
			} else if snapshot.obfs != nil {
				if dn := snapshot.obfs.DeobfuscateTo(raw, deobfsBuf); dn > 0 {
					if m := l.lookupMigratedSessionLocked(deobfsBuf[:dn], port, conn, source, true); m != nil {
						session = m
						payload = deobfsBuf[:dn]
						usedObfs = snapshot.obfs
					}
				}
			}
			if session == nil {
				_, chunks, qErr = tlsinbound.ExtractQUICInitialCrypto(raw)
				if qErr == nil {
					payload = raw
				} else if snapshot.obfs != nil {
					if dn := snapshot.obfs.DeobfuscateTo(raw, deobfsBuf); dn > 0 {
						_, chunks, qErr = tlsinbound.ExtractQUICInitialCrypto(deobfsBuf[:dn])
						if qErr == nil {
							payload = deobfsBuf[:dn]
							usedObfs = snapshot.obfs
						}
					}
				}
			}
		default:
			payload = raw
			session = l.lookupMigratedSessionLocked(payload, port, conn, source, false)
			if session == nil {
				_, chunks, qErr = tlsinbound.ExtractQUICInitialCrypto(payload)
			}
		}

		if session != nil {
			e.enqueueQUICPacket(session, payload)
			l.mu.Unlock()
			continue
		}

		// Anti-scanning classification path: only valid QUIC v1/v2 Initial packets are examined.
		// Invalid/garbage UDP probes and forged 1-RTT packets with unknown DCIDs are silently dropped.
		if qErr != nil || len(payload) == 0 {
			if l.guard != nil {
				l.guard.recordFailure(peerIP, now)
			}
			l.mu.Unlock()
			continue
		}

		p := l.pending[key]
		if p != nil && p.obfs != usedObfs {
			l.dropPendingLocked(key)
			p = nil
		}
		if p == nil {
			if len(l.pending) >= maxQUICPendingHandshakes || l.pendingPeers[peerIP] >= maxQUICPendingPerPeer {
				l.mu.Unlock()
				continue
			}
			p = &quicPendingHandshake{created: now, peerIP: peerIP, obfs: usedObfs}
			l.pending[key] = p
			l.pendingPeers[peerIP]++
		}

		if len(p.packets) >= maxQUICPendingPackets || p.bytes+len(payload) > maxQUICPendingBytes {
			l.dropPendingLocked(key)
			l.mu.Unlock()
			continue
		}
		addErr := error(nil)
		for _, c := range chunks {
			if addErr = p.cryptoBuf.Add(c.Offset, c.Data); addErr != nil {
				break
			}
		}
		if addErr != nil {
			l.dropPendingLocked(key)
			l.mu.Unlock()
			continue
		}
		pktCopy := append([]byte(nil), payload...)
		p.packets = append(p.packets, pktCopy)
		p.bytes += len(payload)

		name, complete, parseErr := tlsinbound.ParseQUICClientHelloSNI(p.cryptoBuf.ContiguousPrefix())
		if parseErr != nil {
			l.dropPendingLocked(key)
			if l.guard != nil {
				l.guard.recordFailure(peerIP, now)
			}
			l.mu.Unlock()
			continue
		}
		if !complete {
			l.mu.Unlock()
			continue
		}

		// Handshake ClientHello complete: remove pending state and match against authorized SNI table.
		packets := p.packets
		sessionObfs := p.obfs
		l.dropPendingLocked(key)

		cfg := snapshot.config
		if name == "" && cfg.RejectEmptySni {
			if l.guard != nil {
				l.guard.recordFailure(peerIP, now)
			}
			l.mu.Unlock()
			continue
		}
		allow := tlsinbound.Config{AllowedSNI: cfg.AllowedSni}
		if name != "" && !allow.Allows(name) {
			if l.guard != nil {
				l.guard.recordFailure(peerIP, now)
			}
			l.mu.Unlock()
			continue
		}
		selected := snapshot.names[name]
		if selected == nil && !snapshot.claimed[name] {
			selected = snapshot.routes[cfg.DefaultRuleId]
		}
		if selected == nil {
			if l.guard != nil && !snapshot.claimed[name] {
				l.guard.recordFailure(peerIP, now)
			}
			l.mu.Unlock()
			continue
		}
		if selected.ctx.Err() != nil || !selected.account.valid() || len(l.sessions) >= 65536 {
			l.mu.Unlock()
			continue
		}

		active := e.connections.Add(1)
		if cap := e.maxConnections.Load(); cap > 0 && active > cap {
			e.connections.Add(-1)
			l.mu.Unlock()
			continue
		}
		if !selected.account.acquire() {
			e.connections.Add(-1)
			l.mu.Unlock()
			continue
		}
		if !selected.runtime.open() {
			selected.account.active.Add(-1)
			e.connections.Add(-1)
			l.mu.Unlock()
			continue
		}
		if !selected.account.addIP(peerIP) {
			selected.runtime.close()
			selected.account.active.Add(-1)
			e.connections.Add(-1)
			l.mu.Unlock()
			continue
		}
		if !selected.runtime.addIP(peerIP) {
			selected.account.removeIP(peerIP)
			selected.runtime.close()
			selected.account.active.Add(-1)
			e.connections.Add(-1)
			l.mu.Unlock()
			continue
		}

		ctx, cancel := context.WithCancel(selected.ctx)
		session = &quicSession{
			listener:     l,
			route:        selected,
			obfs:         sessionObfs,
			peerAddr:     source.Addr(),
			peerIP:       peerIP,
			activePort:   port,
			activeSource: source,
			queue:        make(chan udpPacket, quicSessionQueueSize),
			ctx:          ctx,
			cancel:       cancel,
		}
		session.reply.Store(&quicReplyTarget{conn: conn, source: source})
		session.activeFlag.Store(1)
		l.sessions[key] = session

		for _, pkt := range packets {
			e.enqueueQUICPacket(session, pkt)
		}

		e.wg.Add(1)
		go e.runQUICSession(session)
		l.mu.Unlock()
	}
}

func (e *Engine) runQUICSession(s *quicSession) {
	l := s.listener
	route := s.route
	a := route.account
	count := route.count
	defer e.wg.Done()
	defer func() {
		s.cancel()
		l.mu.Lock()
		curKey := quicPeerKey{port: s.activePort, source: s.activeSource}
		if l.sessions[curKey] == s {
			delete(l.sessions, curKey)
		}
		for _, cid := range s.scids {
			if l.dcids[cid] == s {
				delete(l.dcids, cid)
				l.dcidLens[len(cid)]--
				if l.dcidLens[len(cid)] <= 0 {
					delete(l.dcidLens, len(cid))
				}
			}
		}
		for {
			select {
			case p := <-s.queue:
				e.udpQueued.Add(-udpQueueCharge(len(p.data)))
				freeUDPPacket(p)
			default:
				l.mu.Unlock()
				a.removeIP(s.peerIP)
				route.runtime.removeIP(s.peerIP)
				route.runtime.close()
				a.active.Add(-1)
				e.connections.Add(-1)
				return
			}
		}
	}()

	stopListener := context.AfterFunc(l.ctx, func() { s.cancel() })
	defer stopListener()

	clientIP := ""
	if rt := s.reply.Load(); rt != nil {
		clientIP = rt.source.Addr().Unmap().String()
	}
	target, release, targetTraffic, err := route.runtime.dialDatagramForClient(s.ctx, &e.udpQueued, clientIP)
	if err != nil {
		return
	}
	defer release()
	tuneUDPConn(target, 8<<20)
	_, directUDP := unwrapUDPConn(target)
	s.rate = connectionRate(target, route.rule)
	defer a.beginMeter(s.rate)()
	defer target.Close()
	stop := context.AfterFunc(s.ctx, func() { target.Close() })
	defer stop()

	timeout := 60 * time.Second
	if cfg := e.node.Load(); cfg != nil && cfg.UdpIdleTimeoutSeconds > 0 {
		timeout = time.Duration(cfg.UdpIdleTimeoutSeconds) * time.Second
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer s.cancel()
		downBudget := newUDPBudget(a, route.runtime.limiter, s.rate)
		defer downBudget.flush()
		buf := make([]byte, maxDatagram)
		var obfsOut []byte
		if s.obfs != nil {
			obfsOut = make([]byte, maxDatagram+tlsinbound.SalamanderSaltLen)
		}
		for {
			n, err := target.Read(buf)
			if err != nil {
				return
			}
			// Capture plaintext server SCID from upstream QUIC Long Header packets
			// so subsequent client port-hopping 1-RTT packets can seamlessly migrate.
			if n >= 11 && buf[0]&0xc0 == 0xc0 {
				if scid, ok := tlsinbound.ExtractQUICLongHeaderSCID(buf[:n]); ok {
					l.registerSessionSCID(s, string(scid))
				}
			}
			ok, fatal := downBudget.consume(n)
			if !ok {
				if fatal {
					return
				}
				continue
			}
			rt := s.reply.Load()
			outPayload := buf[:n]
			if s.obfs != nil {
				m := s.obfs.ObfuscateTo(buf[:n], obfsOut)
				if m <= 0 {
					downBudget.refund(n)
					continue
				}
				outPayload = obfsOut[:m]
			}
			written, err := rt.conn.WriteToUDPAddrPort(outPayload, rt.source)
			if err != nil {
				downBudget.refund(n)
				return
			}
			if written < len(outPayload) {
				downBudget.refund(max(0, n-written))
			}
			count.Add(int64(n))
			targetTraffic.Add(int64(n))
			if s.activeFlag.Load() == 0 {
				s.activeFlag.Store(1)
			}
		}
	}()
	defer func() { s.cancel(); target.Close(); <-done }()

	upBudget := newUDPBudget(a, route.runtime.limiter, s.rate)
	defer upBudget.flush()

	lastActive := time.Now()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
			upBudget.flush()
			if s.activeFlag.Swap(0) != 0 {
				lastActive = time.Now()
			}
			if !a.billingAllowed(s.rate) || time.Since(lastActive) > timeout || route.rule.EgressNodeId == 0 && route.rule.EgressGroupId == 0 && !e.targetAllowed(target) {
				return
			}
		case p := <-s.queue:
			n := len(p.data)
			e.udpQueued.Add(-udpQueueCharge(n))
			ok, fatal := upBudget.consume(n)
			if !ok {
				freeUDPPacket(p)
				if fatal {
					return
				}
				continue
			}
			if !directUDP {
				_ = target.SetWriteDeadline(time.Now().Add(time.Second))
			}
			written, err := target.Write(p.data)
			freeUDPPacket(p)
			if written < n {
				upBudget.refund(n - written)
			}
			if !directUDP {
				_ = target.SetWriteDeadline(time.Time{})
			}
			if err != nil || written != n {
				return
			}
			count.Add(int64(written))
			targetTraffic.Add(int64(written))
		}
	}
}
