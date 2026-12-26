package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	dnsCacheFreshTTL   = 60 * time.Second
	dnsCacheStaleGrace = 10 * time.Minute
	dnsCacheMaxEntries = 2048
)

type dnsCacheEntry struct {
	addrs     []netip.Addr
	fetchedAt time.Time
}

// targetDNSCache provides short-lived in-memory DNS caching with TCP DNS
// fallback and bounded stale-while-error grace so transient UDP-53 packet loss
// on congested VPS links does not knock out healthy forwarding targets.
type targetDNSCache struct {
	mu          sync.RWMutex
	entries     map[string]dnsCacheEntry
	lookupUDP   func(ctx context.Context, host string) ([]netip.Addr, error)
	lookupTCP   func(ctx context.Context, host string) ([]netip.Addr, error)
	nowFn       func() time.Time
	freshTTL    time.Duration
	staleGrace  time.Duration
	tcpServers  []string
	serversOnce sync.Once
}

func newTargetDNSCache() *targetDNSCache {
	c := &targetDNSCache{
		entries:    map[string]dnsCacheEntry{},
		nowFn:      time.Now,
		freshTTL:   dnsCacheFreshTTL,
		staleGrace: dnsCacheStaleGrace,
	}
	c.lookupUDP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	c.lookupTCP = c.defaultLookupTCP
	return c
}

func (c *targetDNSCache) resolveTCPServers() []string {
	c.serversOnce.Do(func() {
		var servers []string
		seen := map[string]bool{}
		add := func(host string) {
			host = strings.TrimSpace(host)
			if host == "" {
				return
			}
			addr := net.JoinHostPort(host, "53")
			if !seen[addr] {
				seen[addr] = true
				servers = append(servers, addr)
			}
		}
		if raw, err := os.ReadFile("/etc/resolv.conf"); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "nameserver") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						if ip, err := netip.ParseAddr(fields[1]); err == nil {
							add(ip.String())
						}
					}
				}
			}
		}
		add("1.1.1.1")
		add("8.8.8.8")
		c.tcpServers = servers
	})
	return c.tcpServers
}

func (c *targetDNSCache) defaultLookupTCP(ctx context.Context, host string) ([]netip.Addr, error) {
	servers := c.resolveTCPServers()
	var lastErr error
	for _, srv := range servers {
		if ctx.Err() != nil {
			break
		}
		srvAddr := srv
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(dialCtx, "tcp", srvAddr)
			},
		}
		tctx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
		addrs, err := r.LookupNetIP(tctx, "ip", host)
		cancel()
		if err == nil && len(addrs) > 0 {
			return addrs, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("tcp dns lookup returned no addresses")
	}
	return nil, lastErr
}

// Resolve resolves host to IP addresses. If allowStaleOnError is true (used on
// live forwarding hot-paths), a recently cached result is returned if both UDP
// and TCP DNS resolution fail transiently. Health probes pass allowStaleOnError=false
// so genuine DNS outages are still detected (after TCP fallback).
func (c *targetDNSCache) Resolve(ctx context.Context, host string, allowStaleOnError bool) ([]netip.Addr, error) {
	host = strings.TrimSpace(host)
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	now := c.nowFn()

	var cached dnsCacheEntry
	var hasCached bool
	if c != nil {
		c.mu.RLock()
		cached, hasCached = c.entries[key]
		c.mu.RUnlock()
		if hasCached && allowStaleOnError && now.Sub(cached.fetchedAt) <= c.freshTTL && len(cached.addrs) > 0 {
			return append([]netip.Addr(nil), cached.addrs...), nil
		}
	}

	udpCtx, cancelUDP := context.WithTimeout(ctx, 1800*time.Millisecond)
	addrs, err := c.lookupUDP(udpCtx, host)
	cancelUDP()
	if err != nil || len(addrs) == 0 {
		// Fallback to TCP DNS to survive severe UDP-53 packet loss.
		tcpAddrs, tcpErr := c.lookupTCP(ctx, host)
		if tcpErr == nil && len(tcpAddrs) > 0 {
			addrs = tcpAddrs
			err = nil
		} else if err == nil {
			err = tcpErr
		}
	}
	if err == nil && len(addrs) > 0 {
		clean := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			clean = append(clean, a.Unmap())
		}
		if c != nil {
			c.mu.Lock()
			if len(c.entries) >= dnsCacheMaxEntries {
				for k, v := range c.entries {
					if now.Sub(v.fetchedAt) > c.staleGrace {
						delete(c.entries, k)
					}
				}
				if len(c.entries) >= dnsCacheMaxEntries {
					for k := range c.entries {
						delete(c.entries, k)
						break
					}
				}
			}
			c.entries[key] = dnsCacheEntry{addrs: clean, fetchedAt: now}
			c.mu.Unlock()
		}
		return append([]netip.Addr(nil), clean...), nil
	}

	if allowStaleOnError && hasCached && now.Sub(cached.fetchedAt) <= c.staleGrace && len(cached.addrs) > 0 {
		return append([]netip.Addr(nil), cached.addrs...), nil
	}
	if err == nil {
		err = errors.New("no such host")
	}
	return nil, err
}
