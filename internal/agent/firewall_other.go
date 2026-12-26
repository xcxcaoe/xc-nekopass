//go:build !linux

package agent

import (
	"context"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

func applyHostFirewall(_ context.Context, spec firewallSpec, _ map[string]bool) (*pb.FirewallStatus, map[string]bool) {
	now := time.Now().Unix()
	if !spec.enabled {
		return &pb.FirewallStatus{
			Enabled:    false,
			Backend:    "unsupported",
			State:      "disabled",
			SyncedUnix: now,
		}, map[string]bool{}
	}
	return &pb.FirewallStatus{
		Enabled:      true,
		Backend:      "unsupported",
		State:        "unsupported",
		PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp),
		Error:        "当前操作系统不支持自动同步 Linux 防火墙",
		SyncedUnix:   now,
	}, map[string]bool{}
}
