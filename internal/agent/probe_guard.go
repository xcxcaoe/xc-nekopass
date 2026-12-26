package agent

import (
	"sync"
	"time"
)

const (
	probeGuardWindow     = 60 * time.Second
	probeGuardMaxEntries = 8192
)

type probeGuardEntry struct {
	windowStart time.Time
	failures    int
	bannedUntil time.Time
}

// probeGuard tracks malformed or unauthorized handshake probes per peer IP
// and silently blackholes abusive scanners in memory for a bounded TTL.
type probeGuard struct {
	mu        sync.Mutex
	threshold int
	banFor    time.Duration
	entries   map[string]*probeGuardEntry
	lastPrune time.Time
}

func newProbeGuard(threshold int, banSeconds int) *probeGuard {
	if threshold <= 0 {
		return nil
	}
	if banSeconds < 60 {
		banSeconds = 600
	}
	return &probeGuard{
		threshold: threshold,
		banFor:    time.Duration(banSeconds) * time.Second,
		entries:   map[string]*probeGuardEntry{},
	}
}

func (g *probeGuard) update(threshold int, banSeconds int) {
	if g == nil {
		return
	}
	if banSeconds < 60 {
		banSeconds = 600
	}
	g.mu.Lock()
	g.threshold = threshold
	g.banFor = time.Duration(banSeconds) * time.Second
	if threshold <= 0 {
		clear(g.entries)
	}
	g.mu.Unlock()
}

func (g *probeGuard) isBanned(ip string, now time.Time) bool {
	if g == nil || ip == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.threshold <= 0 {
		return false
	}
	e := g.entries[ip]
	if e == nil {
		return false
	}
	if !e.bannedUntil.IsZero() {
		if now.Before(e.bannedUntil) {
			return true
		}
		delete(g.entries, ip)
	}
	return false
}

// recordFailure increments the per-IP unauthorized/malformed probe counter and
// returns true if the IP is now blackholed.
func (g *probeGuard) recordFailure(ip string, now time.Time) bool {
	if g == nil || ip == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.threshold <= 0 {
		return false
	}
	if now.Sub(g.lastPrune) > 30*time.Second || len(g.entries) >= probeGuardMaxEntries {
		g.pruneLocked(now)
	}
	e := g.entries[ip]
	if e == nil {
		if len(g.entries) >= probeGuardMaxEntries {
			// Evict oldest arbitrary entry to keep memory strictly bounded.
			for k := range g.entries {
				delete(g.entries, k)
				break
			}
		}
		e = &probeGuardEntry{windowStart: now}
		g.entries[ip] = e
	}
	if !e.bannedUntil.IsZero() && now.Before(e.bannedUntil) {
		return true
	}
	if now.Sub(e.windowStart) > probeGuardWindow {
		e.windowStart = now
		e.failures = 0
		e.bannedUntil = time.Time{}
	}
	e.failures++
	if e.failures >= g.threshold {
		e.bannedUntil = now.Add(g.banFor)
		return true
	}
	return false
}

func (g *probeGuard) pruneLocked(now time.Time) {
	g.lastPrune = now
	for ip, e := range g.entries {
		if !e.bannedUntil.IsZero() {
			if !now.Before(e.bannedUntil) {
				delete(g.entries, ip)
			}
			continue
		}
		if now.Sub(e.windowStart) > probeGuardWindow {
			delete(g.entries, ip)
		}
	}
}
