//go:build linux

package agent

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

const iptablesChainName = "NEKOPASS_AUTO"

func runCmd(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

func isPermissionOrContainerErr(output string) bool {
	low := strings.ToLower(output)
	return strings.Contains(low, "operation not permitted") ||
		strings.Contains(low, "permission denied") ||
		strings.Contains(low, "must be root") ||
		strings.Contains(low, "can't initialize iptables table") ||
		strings.Contains(low, "no such file or directory") ||
		strings.Contains(low, "protocol not supported")
}

func firewalldRunning(ctx context.Context) bool {
	if _, err := exec.LookPath("firewall-cmd"); err != nil {
		return false
	}
	out, err := runCmd(ctx, "", "firewall-cmd", "--state")
	return err == nil && strings.Contains(strings.ToLower(out), "running")
}

func ufwActive(ctx context.Context) bool {
	if _, err := exec.LookPath("ufw"); err != nil {
		return false
	}
	out, err := runCmd(ctx, "", "ufw", "status")
	return err == nil && strings.Contains(strings.ToLower(out), "status: active")
}

func firewalldTokens(tcp, udp []portRange) map[string]bool {
	tokens := make(map[string]bool, len(tcp)+len(udp))
	for _, r := range tcp {
		if r.start == r.end {
			tokens[fmt.Sprintf("%d/tcp", r.start)] = true
		} else {
			tokens[fmt.Sprintf("%d-%d/tcp", r.start, r.end)] = true
		}
	}
	for _, r := range udp {
		if r.start == r.end {
			tokens[fmt.Sprintf("%d/udp", r.start)] = true
		} else {
			tokens[fmt.Sprintf("%d-%d/udp", r.start, r.end)] = true
		}
	}
	return tokens
}

func syncFirewalld(ctx context.Context, spec firewallSpec, prevManaged map[string]bool) (*pb.FirewallStatus, map[string]bool) {
	now := time.Now().Unix()
	wanted := map[string]bool{}
	if spec.enabled {
		wanted = firewalldTokens(spec.tcp, spec.udp)
	}
	nextManaged := map[string]bool{}
	var errs []string

	for tok := range prevManaged {
		if !wanted[tok] {
			out, err := runCmd(ctx, "", "firewall-cmd", "--remove-port="+tok)
			if err != nil && !strings.Contains(strings.ToLower(out), "not_enabled") {
				errs = append(errs, tok+": "+out)
			}
		} else {
			nextManaged[tok] = true
		}
	}
	for tok := range wanted {
		if prevManaged[tok] {
			nextManaged[tok] = true
			continue
		}
		out, err := runCmd(ctx, "", "firewall-cmd", "--add-port="+tok)
		if err != nil && !strings.Contains(strings.ToLower(out), "already_enabled") {
			if isPermissionOrContainerErr(out) {
				return &pb.FirewallStatus{
					Enabled:    spec.enabled,
					Backend:    "firewalld",
					State:      "unsupported",
					Error:      "当前节点缺少 firewalld 管理权限，请参考规则详情手动放行端口",
					SyncedUnix: now,
				}, nextManaged
			}
			errs = append(errs, tok+": "+out)
			continue
		}
		nextManaged[tok] = true
	}

	if !spec.enabled {
		return &pb.FirewallStatus{
			Enabled:    false,
			Backend:    "firewalld",
			State:      "disabled",
			SyncedUnix: now,
		}, map[string]bool{}
	}
	if len(errs) > 0 {
		return &pb.FirewallStatus{
			Enabled:      true,
			Backend:      "firewalld",
			State:        "error",
			PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp),
			Error:        truncateMsg(strings.Join(errs, "; "), 240),
			SyncedUnix:   now,
		}, nextManaged
	}
	return &pb.FirewallStatus{
		Enabled:      true,
		Backend:      "firewalld",
		State:        "synced",
		PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp),
		SyncedUnix:   now,
	}, nextManaged
}

func syncIPTablesBin(ctx context.Context, bin string, spec firewallSpec) (bool, string) {
	if _, err := exec.LookPath(bin); err != nil {
		return false, ""
	}
	if !spec.enabled {
		// Cleanly detach our dedicated chain without touching any other host rules.
		for i := 0; i < 4; i++ {
			if _, err := runCmd(ctx, "", bin, "-w", "3", "-D", "INPUT", "-j", iptablesChainName); err != nil {
				break
			}
		}
		_, _ = runCmd(ctx, "", bin, "-w", "3", "-F", iptablesChainName)
		_, _ = runCmd(ctx, "", bin, "-w", "3", "-X", iptablesChainName)
		return true, ""
	}
	// Ensure dedicated chain exists.
	if out, err := runCmd(ctx, "", bin, "-w", "3", "-N", iptablesChainName); err != nil {
		if !strings.Contains(strings.ToLower(out), "chain already exists") {
			return false, out
		}
	}
	if out, err := runCmd(ctx, "", bin, "-w", "3", "-F", iptablesChainName); err != nil {
		return false, out
	}
	for _, r := range spec.tcp {
		dport := fmt.Sprintf("%d", r.start)
		if r.start != r.end {
			dport = fmt.Sprintf("%d:%d", r.start, r.end)
		}
		if out, err := runCmd(ctx, "", bin, "-w", "3", "-A", iptablesChainName, "-p", "tcp", "--dport", dport, "-j", "ACCEPT"); err != nil {
			return false, out
		}
	}
	for _, r := range spec.udp {
		dport := fmt.Sprintf("%d", r.start)
		if r.start != r.end {
			dport = fmt.Sprintf("%d:%d", r.start, r.end)
		}
		if out, err := runCmd(ctx, "", bin, "-w", "3", "-A", iptablesChainName, "-p", "udp", "--dport", dport, "-j", "ACCEPT"); err != nil {
			return false, out
		}
	}
	// Ensure INPUT jumps to NEKOPASS_AUTO at position 1 so ACCEPT takes precedence over UFW/INPUT DROP while non-matching packets return untouched.
	if _, err := runCmd(ctx, "", bin, "-w", "3", "-C", "INPUT", "-j", iptablesChainName); err != nil {
		if out, iErr := runCmd(ctx, "", bin, "-w", "3", "-I", "INPUT", "1", "-j", iptablesChainName); iErr != nil {
			return false, out
		}
	}
	return true, ""
}

func syncNftables(ctx context.Context, spec firewallSpec) (bool, string) {
	if _, err := exec.LookPath("nft"); err != nil {
		return false, ""
	}
	if !spec.enabled {
		_, _ = runCmd(ctx, "", "nft", "delete", "table", "inet", "nekopass_auto")
		return true, ""
	}
	// Flush/recreate dedicated table atomically so host tables are never touched.
	script := "add table inet nekopass_auto\nflush table inet nekopass_auto\n" + buildNftablesScript(spec.tcp, spec.udp)
	if out, err := runCmd(ctx, script, "nft", "-f", "-"); err != nil {
		return false, out
	}
	return true, ""
}

func applyHostFirewall(ctx context.Context, spec firewallSpec, prevManaged map[string]bool) (*pb.FirewallStatus, map[string]bool) {
	now := time.Now().Unix()

	// 1. If firewalld is active, manage ports natively via firewall-cmd so inet firewalld allows them.
	if firewalldRunning(ctx) {
		return syncFirewalld(ctx, spec, prevManaged)
	}

	// 2. Prefer iptables/ip6tables dedicated INPUT chain when available (works natively with both UFW and raw iptables/iptables-nft).
	hasIPTables := false
	if _, err := exec.LookPath("iptables"); err == nil {
		hasIPTables = true
	}
	isUFW := ufwActive(ctx)
	if hasIPTables {
		ok4, err4 := syncIPTablesBin(ctx, "iptables", spec)
		if !ok4 {
			if isPermissionOrContainerErr(err4) {
				// Fallback check: maybe nftables works if iptables legacy failed.
				if !isUFW {
					if okNft, errNft := syncNftables(ctx, spec); okNft {
						state := "synced"
						if !spec.enabled {
							state = "disabled"
						}
						return &pb.FirewallStatus{
							Enabled:      spec.enabled,
							Backend:      "nftables",
							State:        state,
							PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp),
							SyncedUnix:   now,
						}, map[string]bool{}
					} else if errNft != "" && !isPermissionOrContainerErr(errNft) {
						return &pb.FirewallStatus{
							Enabled:      spec.enabled,
							Backend:      "nftables",
							State:        "error",
							PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp),
							Error:        truncateMsg(errNft, 240),
							SyncedUnix:   now,
						}, map[string]bool{}
					}
				}
				return &pb.FirewallStatus{
					Enabled:    spec.enabled,
					Backend:    "unsupported",
					State:      "unsupported",
					Error:      "当前节点缺少宿主机防火墙内核权限（常见于无 NET_ADMIN 权限的 LXC 容器），请参考规则详情手动放行",
					SyncedUnix: now,
				}, map[string]bool{}
			}
			return &pb.FirewallStatus{
				Enabled:      spec.enabled,
				Backend:      "iptables",
				State:        "error",
				PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp),
				Error:        truncateMsg(err4, 240),
				SyncedUnix:   now,
			}, map[string]bool{}
		}
		// Best-effort ip6tables sync (ignore if IPv6 kernel module is absent).
		_, _ = syncIPTablesBin(ctx, "ip6tables", spec)
		backend := "iptables"
		if isUFW {
			backend = "ufw+iptables"
		}
		if !spec.enabled {
			return &pb.FirewallStatus{
				Enabled:    false,
				Backend:    backend,
				State:      "disabled",
				SyncedUnix: now,
			}, map[string]bool{}
		}
		return &pb.FirewallStatus{
			Enabled:      true,
			Backend:      backend,
			State:        "synced",
			PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp),
			SyncedUnix:   now,
		}, map[string]bool{}
	}

	// 3. Fallback to pure nftables when iptables binary is absent (e.g. minimal Alpine/Debian).
	if _, err := exec.LookPath("nft"); err == nil {
		okNft, errNft := syncNftables(ctx, spec)
		if okNft {
			state := "synced"
			if !spec.enabled {
				state = "disabled"
			}
			return &pb.FirewallStatus{
				Enabled:      spec.enabled,
				Backend:      "nftables",
				State:        state,
				PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp),
				SyncedUnix:   now,
			}, map[string]bool{}
		}
		if isPermissionOrContainerErr(errNft) {
			return &pb.FirewallStatus{
				Enabled:    spec.enabled,
				Backend:    "unsupported",
				State:      "unsupported",
				Error:      "当前节点缺少 nftables 内核权限（如受限容器），请手动放行端口",
				SyncedUnix: now,
			}, map[string]bool{}
		}
		return &pb.FirewallStatus{
			Enabled:      spec.enabled,
			Backend:      "nftables",
			State:        "error",
			PortsSummary: summarizeFirewallPorts(spec.tcp, spec.udp),
			Error:        truncateMsg(errNft, 240),
			SyncedUnix:   now,
		}, map[string]bool{}
	}

	if !spec.enabled {
		return &pb.FirewallStatus{Enabled: false, Backend: "none", State: "disabled", SyncedUnix: now}, map[string]bool{}
	}
	return &pb.FirewallStatus{
		Enabled:    true,
		Backend:    "unsupported",
		State:      "unsupported",
		Error:      "节点未安装 iptables / nftables / firewalld，未检测到本机防火墙",
		SyncedUnix: now,
	}, map[string]bool{}
}

func truncateMsg(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
