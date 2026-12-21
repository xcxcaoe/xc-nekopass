package agent

import (
	"context"
	"errors"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/tunnel"
	"golang.org/x/time/rate"
)

type targetTrafficKey struct{}

const (
	targetTrafficHalfLife  = 30 * time.Second
	targetFailThreshold    = 2
	targetBaseCooldown     = 15 * time.Second
	targetMaxCooldown      = 60 * time.Second
)

type ruleRuntime struct {
	egress              *egressManager
	group               atomic.Pointer[pb.Rule]
	mu                  sync.Mutex
	policy              *pb.Rule
	active              int
	ips                 map[string]int
	targets             []string
	targetActive        []int
	targetBytes         []atomic.Int64
	targetLastSample    []int64
	targetRecent        []float64
	targetDecayAt       []time.Time
	targetFails         []int
	targetCooldownUntil []time.Time
	next                int
	limiter             *rate.Limiter
	dialTimeout         time.Duration
	idleTimeout         time.Duration
	h2                  *h2Transport
	dialTarget          func(context.Context, string, string) (net.Conn, error)
	onDialResult        func(target string, latency time.Duration, err error)
}

func newRuleRuntime(r *pb.Rule) *ruleRuntime {
	targets := append([]string{}, r.Targets...)
	if len(targets) == 0 {
		targets = []string{net.JoinHostPort(r.TargetHost, strconv.Itoa(int(r.TargetPort)))}
	}
	n := len(targets)
	now := time.Now()
	decayAt := make([]time.Time, n)
	for i := range decayAt {
		decayAt[i] = now
	}
	v := &ruleRuntime{
		policy:              r,
		ips:                 map[string]int{},
		targets:             targets,
		targetActive:        make([]int, n),
		targetBytes:         make([]atomic.Int64, n),
		targetLastSample:    make([]int64, n),
		targetRecent:        make([]float64, n),
		targetDecayAt:       decayAt,
		targetFails:         make([]int, n),
		targetCooldownUntil: make([]time.Time, n),
	}
	v.group.Store(r)
	if r.SpeedBps > 0 {
		v.limiter = rate.NewLimiter(rate.Limit(r.SpeedBps), int(max(int64(BufferSize), min(r.SpeedBps/100, 1<<20))))
	}
	return v
}
func (r *ruleRuntime) open() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.policy.ConnectionLimit > 0 && r.active >= int(r.policy.ConnectionLimit) {
		return false
	}
	r.active++
	return true
}
func (r *ruleRuntime) close() { r.mu.Lock(); r.active--; r.mu.Unlock() }
func (r *ruleRuntime) addIP(ip string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ips[ip] == 0 && r.policy.IpLimit > 0 && len(r.ips) >= int(r.policy.IpLimit) {
		return false
	}
	r.ips[ip]++
	return true
}
func (r *ruleRuntime) removeIP(ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ips[ip]--
	if r.ips[ip] <= 0 {
		delete(r.ips, ip)
	}
}

func (r *ruleRuntime) targetTrafficCounter(i int) *atomic.Int64 {
	if i < 0 || i >= len(r.targetBytes) {
		return nil
	}
	return &r.targetBytes[i]
}

func (r *ruleRuntime) recordTargetSuccess(i int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i >= 0 && i < len(r.targetFails) {
		r.targetFails[i] = 0
		r.targetCooldownUntil[i] = time.Time{}
	}
}

func (r *ruleRuntime) recordTargetFailure(i int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if i < 0 || i >= len(r.targetFails) || len(r.targets) <= 1 {
		return
	}
	r.targetFails[i]++
	if r.targetFails[i] < targetFailThreshold {
		return
	}
	shift := r.targetFails[i] - targetFailThreshold
	if shift > 3 {
		shift = 3
	}
	cooldown := targetBaseCooldown << shift
	if cooldown > targetMaxCooldown {
		cooldown = targetMaxCooldown
	}
	r.targetCooldownUntil[i] = time.Now().Add(cooldown)
}

func (r *ruleRuntime) targetTrafficScoreLocked(i int, now time.Time) float64 {
	total := r.targetBytes[i].Load()
	delta := total - r.targetLastSample[i]
	if delta < 0 {
		delta = 0
	}
	elapsed := now.Sub(r.targetDecayAt[i])
	if elapsed > 0 {
		decay := math.Pow(0.5, elapsed.Seconds()/targetTrafficHalfLife.Seconds())
		r.targetRecent[i] *= decay
		r.targetDecayAt[i] = now
	}
	if delta > 0 {
		r.targetRecent[i] += float64(delta)
		r.targetLastSample[i] = total
	}
	// Blend short-term throughput pressure with cumulative byte balance and a small
	// active-connection guard so sudden bursts don't pile onto a freshly opened stream.
	return r.targetRecent[i] + float64(total)*0.15 + float64(r.targetActive[i])*65536
}

func normalizeHashKey(clientIP string) string {
	key := strings.TrimSpace(clientIP)
	if host, _, err := net.SplitHostPort(key); err == nil && host != "" {
		key = host
	}
	if ip := net.ParseIP(key); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	return key
}

func (r *ruleRuntime) selectTarget(excluded map[int]bool) int {
	return r.selectTargetFor(excluded, "")
}

func (r *ruleRuntime) selectTargetFor(excluded map[int]bool, clientIP string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	healthy := make([]int, 0, len(r.targets))
	all := make([]int, 0, len(r.targets))
	for i := range r.targets {
		if excluded[i] {
			continue
		}
		all = append(all, i)
		if r.targetCooldownUntil[i].IsZero() || !now.Before(r.targetCooldownUntil[i]) {
			healthy = append(healthy, i)
		}
	}
	candidates := healthy
	if len(candidates) == 0 {
		candidates = all
	}
	if len(candidates) == 0 {
		return -1
	}
	inCandidates := func(idx int) bool {
		for _, c := range candidates {
			if c == idx {
				return true
			}
		}
		return false
	}

	selected := candidates[rand.IntN(len(candidates))]
	switch r.policy.Balance {
	case "round_robin":
		for j := 0; j < len(r.targets); j++ {
			i := (r.next + j) % len(r.targets)
			if inCandidates(i) {
				selected = i
				r.next = (i + 1) % len(r.targets)
				break
			}
		}
	case "least_connections":
		for _, i := range candidates {
			if r.targetActive[i] < r.targetActive[selected] {
				selected = i
			}
		}
	case "least_traffic":
		bestScore := r.targetTrafficScoreLocked(selected, now)
		for _, i := range candidates {
			score := r.targetTrafficScoreLocked(i, now)
			if score < bestScore || (score == bestScore && r.targetActive[i] < r.targetActive[selected]) {
				bestScore = score
				selected = i
			}
		}
	case "ip_hash":
		key := normalizeHashKey(clientIP)
		if key != "" {
			h := fnv.New64a()
			_, _ = h.Write([]byte(key))
			start := int(h.Sum64() % uint64(len(r.targets)))
			for j := 0; j < len(r.targets); j++ {
				i := (start + j) % len(r.targets)
				if inCandidates(i) {
					selected = i
					break
				}
			}
		}
	case "failover":
		selected = candidates[0]
		for _, i := range candidates {
			if i < selected {
				selected = i
			}
		}
	}
	r.targetActive[selected]++
	return selected
}
func (r *ruleRuntime) releaseTarget(i int) { r.mu.Lock(); r.targetActive[i]--; r.mu.Unlock() }
func (r *ruleRuntime) dial(ctx context.Context) (net.Conn, func(), error) {
	c, release, _, err := r.dialRoute(ctx)
	return c, release, err
}
func (r *ruleRuntime) dialRoute(ctx context.Context) (net.Conn, func(), string, error) {
	c, release, addr, _, err := r.dialRouteForClient(ctx, "")
	return c, release, addr, err
}
type trafficRecorder struct {
	target *atomic.Int64
	egress *atomic.Int64
}

func (t trafficRecorder) Add(n int64) {
	if n <= 0 {
		return
	}
	if t.target != nil {
		t.target.Add(n)
	}
	if t.egress != nil {
		t.egress.Add(n)
	}
}

func (r *ruleRuntime) dialRouteForClient(ctx context.Context, clientIP string) (net.Conn, func(), string, trafficRecorder, error) {
	tried := map[int]bool{}
	var last error
	timeout := r.dialTimeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for len(tried) < len(r.targets) {
		i := r.selectTargetFor(tried, clientIP)
		if i < 0 {
			break
		}
		tried[i] = true
		d := net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}
		var c net.Conn
		var e error
		var releaseExit func()
		var egressBytes *atomic.Int64
		dialStart := time.Now()
		if r.policy.EgressGroupId != 0 {
			c, releaseExit, egressBytes, e = r.egress.dialForClient(dialCtx, ctx, r.group.Load(), r.targets[i], false, clientIP)
		} else if r.policy.EgressNodeId == 0 {
			if r.dialTarget != nil {
				c, e = r.dialTarget(dialCtx, "tcp", r.targets[i])
			} else {
				c, e = d.DialContext(dialCtx, "tcp", r.targets[i])
			}
		} else {
			if tunnel.H3(r.policy.TunnelProtocol) {
				c, e = r.h2.h3.Dial(dialCtx, ctx, r.policy, r.targets[i], false, nil)
			} else if tunnel.H2(r.policy.TunnelProtocol) {
				if r.h2 == nil {
					r.releaseTarget(i)
					return nil, nil, "", trafficRecorder{}, errors.New("TLS transport unavailable")
				}
				c, e = r.h2.Dial(dialCtx, ctx, r.policy, r.targets[i])
			} else if r.policy.Mux.GetEnabled() && r.h2 != nil {
				c, e = r.h2.rawMux.Dial(dialCtx, ctx, r.policy, r.targets[i], false)
			} else {
				c, e = dialTunnel(dialCtx, r.policy, r.targets[i])
			}
		}
		if e == nil {
			r.recordTargetSuccess(i)
			if r.onDialResult != nil {
				r.onDialResult(r.targets[i], time.Since(dialStart), nil)
			}
			if r.policy.EgressGroupId == 0 {
				c = &billedConn{Conn: c, rate: ruleRate(r.policy)}
			}
			return c, func() {
				if releaseExit != nil {
					releaseExit()
				}
				r.releaseTarget(i)
			}, r.targets[i], trafficRecorder{target: r.targetTrafficCounter(i), egress: egressBytes}, nil
		}
		if r.onDialResult != nil {
			r.onDialResult(r.targets[i], 0, e)
		}
		r.recordTargetFailure(i)
		r.releaseTarget(i)
		last = e
		if dialCtx.Err() != nil {
			break
		}
	}
	if last == nil {
		last = errors.New("no targets")
	}
	return nil, nil, "", trafficRecorder{}, last
}

func (r *ruleRuntime) configureNode(c *pb.NodeConfig) {
	r.dialTimeout = time.Duration(c.DialTimeoutSeconds) * time.Second
	r.idleTimeout = time.Duration(c.IdleTimeoutSeconds) * time.Second
}
