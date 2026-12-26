package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/nekopass/nekopass/internal/networkpolicy"
)

func (e *Engine) dialTarget(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{KeepAlive: 30 * time.Second, ControlContext: func(_ context.Context, _, resolved string, _ syscall.RawConn) error {
		return e.targetPolicy.Load().CheckResolved(resolved)
	}}
	// Use the resilient DNS cache (short TTL + TCP DNS fallback + stale-on-error
	// grace) for domain targets so transient UDP-53 packet loss on congested hosts
	// does not break live forwarding connections.
	if e.dnsCache != nil {
		if host, port, err := net.SplitHostPort(address); err == nil && host != "" {
			if _, ipErr := netip.ParseAddr(host); ipErr != nil {
				addrs, resErr := e.dnsCache.Resolve(ctx, host, true)
				if resErr == nil && len(addrs) > 0 {
					policy := e.targetPolicy.Load()
					var allowed []netip.Addr
					for _, a := range addrs {
						if policy != nil && policy.Denied(a) {
							continue
						}
						allowed = append(allowed, a)
					}
					if len(allowed) == 0 {
						return nil, errors.New("target rejected by administrator network policy")
					}
					limit := min(2, len(allowed))
					var lastErr error
					for i := 0; i < limit; i++ {
						c, derr := d.DialContext(ctx, network, net.JoinHostPort(allowed[i].String(), port))
						if derr == nil {
							if !e.targetAllowed(c) {
								c.Close()
								return nil, errors.New("target rejected by administrator network policy")
							}
							return c, nil
						}
						lastErr = derr
					}
					return nil, lastErr
				}
			}
		}
	}
	c, err := d.DialContext(ctx, network, address)
	if err == nil && !e.targetAllowed(c) {
		c.Close()
		return nil, errors.New("target rejected by administrator network policy")
	}
	return c, err
}

func (e *Engine) targetAllowed(c net.Conn) bool {
	p := e.targetPolicy.Load()
	return p == nil || p.CheckResolved(c.RemoteAddr().String()) == nil
}

// Compile before accepting configuration so malformed policies fail closed.
func targetPolicy(configured bool, values []string) (*networkpolicy.Policy, error) {
	if !configured {
		return nil, nil
	}
	return networkpolicy.Compile(values)
}
