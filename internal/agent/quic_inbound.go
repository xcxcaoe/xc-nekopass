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
	config  *pb.SharedTLSInbound
	names   map[string]*quicInboundRoute
	routes  map[int64]*quicInboundRoute
	claimed map[string]bool
}

type quicPendingHandshake struct {
	created   time.Time
	peerIP    string
	cryptoBuf tlsinbound.QUICCryptoBuffer
	packets   [][]byte
	bytes     int
}

type quicSession struct {
	listener *quicInboundListener
	route    *quicInboundRoute
	source   netip.AddrPort
	rate     int64
	queue    chan []byte
	ctx      context.Context
	cancel   context.CancelFunc
	last     atomic.Int64
}

type quicInboundListener struct {
	conn     *net.UDPConn
	address  string
	ctx      context.Context
	cancel   context.CancelFunc
	snapshot atomic.Pointer[quicInboundSnapshot]

	mu           sync.Mutex
	sessions     map[netip.AddrPort]*quicSession
	pending      map[netip.AddrPort]*quicPendingHandshake
	pendingPeers map[string]int
}

// Called with Engine.mu held. Opens a shared UDP/QUIC SNI passthrough listener
// only on SharedTLSInbounds that actually have at least one UDP rule assigned.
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
	if c.Node != nil && c.Node.Enabled {
		for _, cfg := range c.Node.TlsInbounds {
			if cfg.Enabled && cfg.Passthrough && hasUDPRule[cfg.Id] {
				wanted[cfg.Id] = cfg
			}
		}
	}

	for id, l := range e.quicInbounds {
		cfg := wanted[id]
		old := l.snapshot.Load()
		if cfg == nil || old.config.Port != cfg.Port || l.address != net.JoinHostPort(c.Node.ListenHost, strconv.Itoa(int(cfg.Port))) {
			l.cancel()
			l.conn.Close()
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
		snapshot := &quicInboundSnapshot{
			config:  cfg,
			names:   map[string]*quicInboundRoute{},
			routes:  map[int64]*quicInboundRoute{},
			claimed: map[string]bool{},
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
			addrStr := net.JoinHostPort(c.Node.ListenHost, strconv.Itoa(int(cfg.Port)))
			udpAddr, err := net.ResolveUDPAddr("udp", addrStr)
			if err != nil {
				for _, r := range snapshot.routes {
					r.cancel()
				}
				errs = append(errs, fmt.Sprintf("QUIC inbound %d: %v", id, err))
				continue
			}
			conn, err := net.ListenUDP("udp", udpAddr)
			if err != nil {
				for _, r := range snapshot.routes {
					r.cancel()
				}
				errs = append(errs, fmt.Sprintf("QUIC inbound %d: %v", id, err))
				continue
			}
			ctx, cancel := context.WithCancel(context.Background())
			l = &quicInboundListener{
				conn:         conn,
				address:      addrStr,
				ctx:          ctx,
				cancel:       cancel,
				sessions:     map[netip.AddrPort]*quicSession{},
				pending:      map[netip.AddrPort]*quicPendingHandshake{},
				pendingPeers: map[string]int{},
			}
			e.quicInbounds[id] = l
			l.snapshot.Store(snapshot)
			e.wg.Add(1)
			go e.readQUICInbound(l)
		} else {
			l.snapshot.Store(snapshot)
		}
	}
	return errs
}

func (l *quicInboundListener) dropPendingLocked(source netip.AddrPort) {
	p := l.pending[source]
	if p == nil {
		return
	}
	delete(l.pending, source)
	l.pendingPeers[p.peerIP]--
	if l.pendingPeers[p.peerIP] <= 0 {
		delete(l.pendingPeers, p.peerIP)
	}
}

func (l *quicInboundListener) prunePendingLocked(now time.Time) {
	for src, p := range l.pending {
		if now.Sub(p.created) > quicPendingTTL {
			l.dropPendingLocked(src)
		}
	}
}

func (e *Engine) readQUICInbound(l *quicInboundListener) {
	defer e.wg.Done()
	defer func() {
		l.mu.Lock()
		for _, s := range l.sessions {
			s.cancel()
		}
		l.mu.Unlock()
	}()

	buffer := make([]byte, maxDatagram)
	lastPrune := time.Now()
	for {
		n, source, err := l.conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
		now := time.Now()

		l.mu.Lock()
		if now.Sub(lastPrune) > time.Second {
			l.prunePendingLocked(now)
			lastPrune = now
		}

		// Fast path: existing authorized QUIC UDP session forwards raw datagrams at wire speed.
		if session := l.sessions[source]; session != nil {
			if session.ctx.Err() == nil && session.route.account.valid() {
				charge := udpQueueCharge(n)
				if e.udpQueued.Add(charge) <= maxQueuedUDPBytes {
					packet := append([]byte(nil), buffer[:n]...)
					select {
					case session.queue <- packet:
						session.last.Store(now.UnixNano())
					default:
						e.udpQueued.Add(-charge)
					}
				} else {
					e.udpQueued.Add(-charge)
				}
			}
			l.mu.Unlock()
			continue
		}

		// Anti-scanning classification path: only valid QUIC v1/v2 Initial packets are examined.
		// Invalid/garbage UDP probes are silently dropped with zero response and zero state.
		_, chunks, qErr := tlsinbound.ExtractQUICInitialCrypto(buffer[:n])
		if qErr != nil {
			l.mu.Unlock()
			continue
		}

		peerIP := source.Addr().String()
		p := l.pending[source]
		if p == nil {
			if len(l.pending) >= maxQUICPendingHandshakes || l.pendingPeers[peerIP] >= maxQUICPendingPerPeer {
				l.mu.Unlock()
				continue
			}
			p = &quicPendingHandshake{created: now, peerIP: peerIP}
			l.pending[source] = p
			l.pendingPeers[peerIP]++
		}

		if len(p.packets) >= maxQUICPendingPackets || p.bytes+n > maxQUICPendingBytes {
			l.dropPendingLocked(source)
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
			l.dropPendingLocked(source)
			l.mu.Unlock()
			continue
		}
		pktCopy := append([]byte(nil), buffer[:n]...)
		p.packets = append(p.packets, pktCopy)
		p.bytes += n

		name, complete, parseErr := tlsinbound.ParseQUICClientHelloSNI(p.cryptoBuf.ContiguousPrefix())
		if parseErr != nil {
			l.dropPendingLocked(source)
			l.mu.Unlock()
			continue
		}
		if !complete {
			l.mu.Unlock()
			continue
		}

		// Handshake ClientHello complete: remove pending state and match against authorized SNI table.
		packets := p.packets
		l.dropPendingLocked(source)

		snapshot := l.snapshot.Load()
		cfg := snapshot.config
		if name == "" && cfg.RejectEmptySni {
			l.mu.Unlock()
			continue
		}
		allow := tlsinbound.Config{AllowedSNI: cfg.AllowedSni}
		if name != "" && !allow.Allows(name) {
			l.mu.Unlock()
			continue
		}
		selected := snapshot.names[name]
		if selected == nil && !snapshot.claimed[name] {
			selected = snapshot.routes[cfg.DefaultRuleId]
		}
		if selected == nil || selected.ctx.Err() != nil || !selected.account.valid() || len(l.sessions) >= 65536 {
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
		session := &quicSession{
			listener: l,
			route:    selected,
			source:   source,
			queue:    make(chan []byte, 16),
			ctx:      ctx,
			cancel:   cancel,
		}
		session.last.Store(now.UnixNano())
		l.sessions[source] = session

		for _, pkt := range packets {
			charge := udpQueueCharge(len(pkt))
			if e.udpQueued.Add(charge) <= maxQueuedUDPBytes {
				select {
				case session.queue <- pkt:
				default:
					e.udpQueued.Add(-charge)
				}
			} else {
				e.udpQueued.Add(-charge)
			}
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
		if l.sessions[s.source] == s {
			delete(l.sessions, s.source)
		}
		for {
			select {
			case p := <-s.queue:
				e.udpQueued.Add(-udpQueueCharge(len(p)))
			default:
				l.mu.Unlock()
				a.removeIP(s.source.Addr().String())
				route.runtime.removeIP(s.source.Addr().String())
				route.runtime.close()
				a.active.Add(-1)
				e.connections.Add(-1)
				return
			}
		}
	}()

	stopListener := context.AfterFunc(l.ctx, func() { s.cancel() })
	defer stopListener()

	target, release, err := route.runtime.dialDatagram(s.ctx, &e.udpQueued)
	if err != nil {
		return
	}
	defer release()
	s.rate = connectionRate(target, route.rule)
	defer a.beginMeter(s.rate)()
	defer target.Close()
	stop := context.AfterFunc(s.ctx, func() { target.Close() })
	defer stop()

	timeout := 60 * time.Second
	if cfg := e.node.Load(); cfg != nil && cfg.UdpIdleTimeoutSeconds > 0 {
		timeout = time.Duration(cfg.UdpIdleTimeoutSeconds) * time.Second
	}

	reserve := func(n int) (*trafficReservation, bool) {
		if s.ctx.Err() != nil || !a.valid() {
			return nil, false
		}
		if limiter := route.runtime.limiter; limiter != nil {
			if limiter.Burst() < n {
				limiter.SetBurst(n)
			}
			if !limiter.AllowN(time.Now(), n) {
				return nil, false
			}
		}
		res, err := a.reserveUDP(n, s.rate)
		if err != nil && err != errUDPRate {
			s.cancel()
		}
		return res, err == nil
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer s.cancel()
		buf := make([]byte, maxDatagram)
		for {
			n, err := target.Read(buf)
			if err != nil {
				return
			}
			reservation, ok := reserve(n)
			if !ok {
				continue
			}
			written, err := l.conn.WriteToUDPAddrPort(buf[:n], s.source)
			reservation.finish(written)
			if err != nil {
				return
			}
			count.Add(int64(written))
			s.last.Store(time.Now().UnixNano())
		}
	}()
	defer func() { s.cancel(); target.Close(); <-done }()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
			if !a.billingAllowed(s.rate) || time.Since(time.Unix(0, s.last.Load())) > timeout || route.rule.EgressNodeId == 0 && route.rule.EgressGroupId == 0 && !e.targetAllowed(target) {
				return
			}
		case p := <-s.queue:
			e.udpQueued.Add(-udpQueueCharge(len(p)))
			reservation, ok := reserve(len(p))
			if !ok {
				continue
			}
			_ = target.SetWriteDeadline(time.Now().Add(time.Second))
			written, err := target.Write(p)
			reservation.finish(written)
			_ = target.SetWriteDeadline(time.Time{})
			if err != nil || written != len(p) {
				return
			}
			count.Add(int64(written))
		}
	}
}
