package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nekopass/nekopass/internal/networkpolicy"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/store"
	"github.com/nekopass/nekopass/internal/tlsinbound"
	"golang.org/x/time/rate"
)

const (
	maxPendingTargetChecksPerNode = 32
	targetCheckWaitTimeout        = 10 * time.Second
	maxRuleTargetHealthReport     = 5000
	maxTargetsPerHealthReport     = 32
)

type targetCheckDispatcher struct {
	mu       sync.Mutex
	queued   map[int64][]*pb.TargetCheckRequest
	waiters  map[string]chan *pb.TargetCheckResponse
	limiters map[int64]*rate.Limiter
}

func newTargetCheckDispatcher() *targetCheckDispatcher {
	return &targetCheckDispatcher{
		queued:   map[int64][]*pb.TargetCheckRequest{},
		waiters:  map[string]chan *pb.TargetCheckResponse{},
		limiters: map[int64]*rate.Limiter{},
	}
}

func (d *targetCheckDispatcher) allowUser(userID int64) bool {
	if d == nil {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.limiters) > 4096 {
		d.limiters = map[int64]*rate.Limiter{}
	}
	lim := d.limiters[userID]
	if lim == nil {
		lim = rate.NewLimiter(rate.Every(500*time.Millisecond), 6)
		d.limiters[userID] = lim
	}
	return lim.Allow()
}

func (d *targetCheckDispatcher) enqueue(nodeID int64, req *pb.TargetCheckRequest) (<-chan *pb.TargetCheckResponse, func(), error) {
	if d == nil || nodeID <= 0 || req == nil || req.RequestId == "" {
		return nil, func() {}, errors.New("目标检测调度器不可用")
	}
	ch := make(chan *pb.TargetCheckResponse, 1)
	d.mu.Lock()
	if len(d.queued[nodeID]) >= maxPendingTargetChecksPerNode {
		d.mu.Unlock()
		return nil, func() {}, errors.New("节点目标检测队列繁忙，请稍后重试")
	}
	d.queued[nodeID] = append(d.queued[nodeID], req)
	d.waiters[req.RequestId] = ch
	d.mu.Unlock()

	cleanup := func() {
		d.mu.Lock()
		delete(d.waiters, req.RequestId)
		list := d.queued[nodeID]
		for i := range list {
			if list[i].RequestId == req.RequestId {
				d.queued[nodeID] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(d.queued[nodeID]) == 0 {
			delete(d.queued, nodeID)
		}
		d.mu.Unlock()
	}
	return ch, cleanup, nil
}

func (d *targetCheckDispatcher) takeForNode(nodeID int64) []*pb.TargetCheckRequest {
	if d == nil || nodeID <= 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	reqs := d.queued[nodeID]
	if len(reqs) == 0 {
		return nil
	}
	delete(d.queued, nodeID)
	return reqs
}

func (d *targetCheckDispatcher) deliverAll(results []*pb.TargetCheckResponse) {
	if d == nil || len(results) == 0 {
		return
	}
	d.mu.Lock()
	for _, res := range results {
		if res == nil || res.RequestId == "" {
			continue
		}
		if ch := d.waiters[res.RequestId]; ch != nil {
			delete(d.waiters, res.RequestId)
			select {
			case ch <- res:
			default:
			}
		}
	}
	d.mu.Unlock()
}

func normalizeTargetHealthStatus(v string) string {
	switch v {
	case "ok", "error", "unknown":
		return v
	default:
		return "unknown"
	}
}

func acceptRuleTargetHealth(ctx context.Context, tx pgx.Tx, nodeID int64, r *pb.AgentMessage) error {
	if r == nil || (len(r.RuleTargetHealth) == 0 && len(r.TargetCheckResults) == 0) {
		return nil
	}
	if len(r.RuleTargetHealth) > maxRuleTargetHealthReport || len(r.TargetCheckResults) > maxPendingTargetChecksPerNode*2 {
		return errors.New("invalid target health report")
	}
	batchStarted := time.Now().UTC()
	upsertItem := func(ruleID int64, t *pb.TargetHealth) error {
		if ruleID <= 0 || t == nil || t.Target == "" || len(t.Target) > 300 {
			return nil
		}
		status := normalizeTargetHealthStatus(t.Status)
		code := truncate(strings.TrimSpace(t.ErrorCode), 64)
		msg := truncate(strings.TrimSpace(t.ErrorMessage), 400)
		tlsWarn := truncate(strings.TrimSpace(t.TlsWarning), 64)
		certSubj := truncate(strings.TrimSpace(t.TlsCertSubject), 160)
		latency := max(int32(0), min(t.LatencyMs, 600000))
		checkedAt := batchStarted
		if t.CheckedUnix > 0 {
			checkedAt = time.Unix(t.CheckedUnix, 0).UTC()
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO rule_target_health(rule_id, node_id, target, status, error_code, error_message, latency_ms, tls_warning, tls_cert_subject, checked_at, updated_at)
			SELECT r.id, $2, $3, $4, $5, $6, $7, $8, $9, $10, now()
			FROM rules r
			WHERE r.id = $1
			ON CONFLICT (rule_id, node_id, target) DO UPDATE
			SET status = EXCLUDED.status,
				error_code = EXCLUDED.error_code,
				error_message = EXCLUDED.error_message,
				latency_ms = EXCLUDED.latency_ms,
				tls_warning = EXCLUDED.tls_warning,
				tls_cert_subject = EXCLUDED.tls_cert_subject,
				checked_at = EXCLUDED.checked_at,
				updated_at = now()`,
			ruleID, nodeID, t.Target, status, code, msg, latency, tlsWarn, certSubj, checkedAt)
		return err
	}

	if len(r.RuleTargetHealth) > 0 {
		for _, rh := range r.RuleTargetHealth {
			if rh == nil || rh.RuleId <= 0 || len(rh.Targets) > maxTargetsPerHealthReport {
				continue
			}
			for _, t := range rh.Targets {
				if err := upsertItem(rh.RuleId, t); err != nil {
					return err
				}
			}
		}
		// Remove stale records owned by this node that were not refreshed in this snapshot.
		if _, err := tx.Exec(ctx, `
			DELETE FROM rule_target_health
			WHERE node_id = $1 AND updated_at < now() - interval '2 seconds'
			  AND updated_at < $2`, nodeID, batchStarted); err != nil {
			return err
		}
	}

	for _, res := range r.TargetCheckResults {
		if res == nil || res.RuleId <= 0 || len(res.Targets) > maxTargetsPerHealthReport {
			continue
		}
		for _, t := range res.Targets {
			if err := upsertItem(res.RuleId, t); err != nil {
				return err
			}
		}
	}
	return nil
}

type ruleTargetCheckInput struct {
	RuleID         int64    `json:"rule_id"`
	NodeID         int64    `json:"node_id"`
	IngressGroupID int64    `json:"ingress_group_id"`
	EgressNodeID   int64    `json:"egress_node_id"`
	EgressGroupID  int64    `json:"egress_group_id"`
	Protocol       string   `json:"protocol"`
	SharedSNI      bool     `json:"shared_sni"`
	SNI            string   `json:"sni"`
	Targets        []string `json:"targets"`
}

type ruleTargetHealthItem struct {
	Target         string `json:"target"`
	Status         string `json:"status"`
	ErrorCode      string `json:"error_code"`
	ErrorMessage   string `json:"error_message"`
	LatencyMs      int32  `json:"latency_ms"`
	TLSWarning     string `json:"tls_warning,omitempty"`
	TLSCertSubject string `json:"tls_cert_subject,omitempty"`
	CheckedAt      string `json:"checked_at,omitempty"`
	NodeID         int64  `json:"node_id,omitempty"`
	NodeName       string `json:"node_name,omitempty"`
}

func summarizeTargetHealth(items []ruleTargetHealthItem) string {
	if len(items) == 0 {
		return "pending"
	}
	errCount, okCount, unknownCount := 0, 0, 0
	for _, it := range items {
		switch it.Status {
		case "error":
			errCount++
		case "ok":
			okCount++
		default:
			unknownCount++
		}
	}
	if errCount == len(items) {
		return "unreachable"
	}
	if errCount > 0 {
		return "degraded"
	}
	if okCount > 0 {
		return "ok"
	}
	if unknownCount > 0 {
		return "unknown"
	}
	return "pending"
}

func (s *Server) pickTargetCheckNode(ctx context.Context, actor store.User, in ruleTargetCheckInput) (nodeID int64, nodeName string, online bool, protoVer int, err error) {
	// 1. Single egress node: target is dialed from the egress node.
	if in.EgressNodeID > 0 {
		var allowed bool
		err = s.Pool.QueryRow(ctx, `
			SELECT n.id, n.name, COALESCE(n.last_seen > now() - interval '15 seconds', false), n.protocol_version,
				($2 OR EXISTS(SELECT 1 FROM user_nodes un WHERE un.user_id=$3 AND un.node_id=n.id))
			FROM nodes n
			WHERE n.id=$1 AND n.enabled AND n.tunnel_exit_enabled`,
			in.EgressNodeID, actor.IsAdmin, actor.ID).Scan(&nodeID, &nodeName, &online, &protoVer, &allowed)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, "", false, 0, errors.New("所选出口节点不存在或已停用")
		}
		if err != nil {
			return 0, "", false, 0, err
		}
		if !allowed {
			return 0, "", false, 0, errors.New("没有该出口节点的权限")
		}
		return nodeID, nodeName, online, protoVer, nil
	}

	// 2. Egress group: pick the best online enabled exit member.
	if in.EgressGroupID > 0 {
		var hasGroup bool
		if err = s.Pool.QueryRow(ctx, `
			SELECT ($2 OR EXISTS(SELECT 1 FROM user_node_groups ug WHERE ug.user_id=$3 AND ug.group_id=$1))
			FROM node_groups g WHERE g.id=$1 AND g.enabled`,
			in.EgressGroupID, actor.IsAdmin, actor.ID).Scan(&hasGroup); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return 0, "", false, 0, errors.New("所选出口节点组不存在或已停用")
			}
			return 0, "", false, 0, err
		}
		if !hasGroup {
			return 0, "", false, 0, errors.New("没有该出口节点组的权限")
		}
		err = s.Pool.QueryRow(ctx, `
			SELECT n.id, n.name, COALESCE(n.last_seen > now() - interval '15 seconds', false) AS online, n.protocol_version
			FROM node_group_members m
			JOIN nodes n ON n.id = m.node_id AND n.enabled AND n.tunnel_exit_enabled
			WHERE m.group_id = $1 AND m.role <> 'disabled'
			  AND ($2 OR EXISTS(SELECT 1 FROM user_nodes un WHERE un.user_id=$3 AND un.node_id=n.id))
			ORDER BY (n.last_seen > now() - interval '15 seconds') DESC NULLS LAST,
				(n.protocol_version >= $4) DESC,
				(m.role = 'active') DESC,
				n.id ASC
			LIMIT 1`,
			in.EgressGroupID, actor.IsAdmin, actor.ID, pb.TargetHealthVersion).Scan(&nodeID, &nodeName, &online, &protoVer)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, "", false, 0, nil
		}
		return nodeID, nodeName, online, protoVer, err
	}

	// 3. Direct forwarding from an ingress group: pick the best online ingress member.
	if in.IngressGroupID > 0 {
		var hasGroup bool
		if err = s.Pool.QueryRow(ctx, `
			SELECT ($2 OR EXISTS(SELECT 1 FROM user_node_groups ug WHERE ug.user_id=$3 AND ug.group_id=$1))
			FROM node_groups g WHERE g.id=$1 AND g.enabled`,
			in.IngressGroupID, actor.IsAdmin, actor.ID).Scan(&hasGroup); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return 0, "", false, 0, errors.New("所选入口组不存在或已停用")
			}
			return 0, "", false, 0, err
		}
		if !hasGroup {
			return 0, "", false, 0, errors.New("没有该入口组的权限")
		}
		err = s.Pool.QueryRow(ctx, `
			SELECT n.id, n.name, COALESCE(n.last_seen > now() - interval '15 seconds', false) AS online, n.protocol_version
			FROM node_group_members m
			JOIN nodes n ON n.id = m.node_id AND n.enabled AND n.ingress_enabled
			WHERE m.group_id = $1 AND m.role <> 'disabled'
			  AND ($2 OR EXISTS(SELECT 1 FROM user_nodes un WHERE un.user_id=$3 AND un.node_id=n.id))
			ORDER BY (n.last_seen > now() - interval '15 seconds') DESC NULLS LAST,
				(n.protocol_version >= $4) DESC,
				(m.role = 'active') DESC,
				n.id ASC
			LIMIT 1`,
			in.IngressGroupID, actor.IsAdmin, actor.ID, pb.TargetHealthVersion).Scan(&nodeID, &nodeName, &online, &protoVer)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, "", false, 0, nil
		}
		return nodeID, nodeName, online, protoVer, err
	}

	// 4. Direct forwarding from a single ingress node.
	if in.NodeID > 0 {
		var allowed bool
		err = s.Pool.QueryRow(ctx, `
			SELECT n.id, n.name, COALESCE(n.last_seen > now() - interval '15 seconds', false), n.protocol_version,
				($2 OR EXISTS(SELECT 1 FROM user_nodes un WHERE un.user_id=$3 AND un.node_id=n.id))
			FROM nodes n
			WHERE n.id=$1 AND n.enabled AND n.ingress_enabled`,
			in.NodeID, actor.IsAdmin, actor.ID).Scan(&nodeID, &nodeName, &online, &protoVer, &allowed)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, "", false, 0, errors.New("所选入口节点不存在或已停用")
		}
		if err != nil {
			return 0, "", false, 0, err
		}
		if !allowed {
			return 0, "", false, 0, errors.New("没有该入口节点的权限")
		}
		return nodeID, nodeName, online, protoVer, nil
	}

	return 0, "", false, 0, errors.New("请先选择入口节点或入口组")
}

func (s *Server) checkRuleTargets(w http.ResponseWriter, r *http.Request) {
	actor := ruleActor(r)
	if !s.targetChecks.allowUser(actor.ID) {
		fail(w, 429, "目标检测请求过于频繁，请稍后再试")
		return
	}
	var in ruleTargetCheckInput
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()

	// When rule_id is specified (e.g. "Re-check now" in rule details), load rule
	// metadata and verify ownership if fields were not overridden.
	if in.RuleID > 0 {
		var ownerID, nid, igid, enid, egid int64
		var protoName, firstSNI string
		var targetsRaw []byte
		var sharedSNI bool
		err := s.Pool.QueryRow(ctx, `
			SELECT user_id, COALESCE(node_id,0), COALESCE(ingress_group_id,0),
				COALESCE(egress_node_id,0), COALESCE(egress_group_id,0), protocol, targets,
				(tls_inbound_id IS NOT NULL OR (ingress_group_id IS NOT NULL AND listen_port=0 AND jsonb_array_length(sni_names)>0)),
				COALESCE(sni_names->>0,'')
			FROM rules WHERE id=$1`, in.RuleID).Scan(&ownerID, &nid, &igid, &enid, &egid, &protoName, &targetsRaw, &sharedSNI, &firstSNI)
		if errors.Is(err, pgx.ErrNoRows) {
			fail(w, 404, "规则不存在")
			return
		}
		if err != nil {
			s.dbError(w, err)
			return
		}
		if !actor.IsAdmin && ownerID != actor.ID {
			fail(w, 403, "无权检测此规则")
			return
		}
		if in.NodeID == 0 && in.IngressGroupID == 0 {
			in.NodeID = nid
			in.IngressGroupID = igid
			in.EgressNodeID = enid
			in.EgressGroupID = egid
		}
		if in.Protocol == "" {
			in.Protocol = protoName
			in.SharedSNI = sharedSNI
		}
		if in.SNI == "" {
			in.SNI = firstSNI
		}
		if len(in.Targets) == 0 {
			_ = json.Unmarshal(targetsRaw, &in.Targets)
		}
	}

	if in.Protocol == "" {
		in.Protocol = "tcp"
	}
	if in.Protocol != "tcp" && in.Protocol != "udp" {
		fail(w, 400, "转发类型无效")
		return
	}
	if len(in.Targets) == 0 || len(in.Targets) > maxTargetsPerHealthReport {
		fail(w, 400, "请填写 1–32 个目标地址")
		return
	}

	settings, err := s.readSettings(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	policy, err := networkpolicy.Compile(settings.TargetDenyCIDRs)
	if err != nil {
		s.dbError(w, err)
		return
	}

	normalized := make([]string, 0, len(in.Targets))
	toProbe := make([]string, 0, len(in.Targets))
	preChecked := map[string]ruleTargetHealthItem{}
	nowRFC := time.Now().UTC().Format(time.RFC3339)

	for _, raw := range in.Targets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		h, startPort, endPort, isRange, parseErr := tlsinbound.ParseTargetPortRange(t)
		if parseErr != nil || !ValidTarget(h) {
			if in.Protocol == "udp" {
				fail(w, 400, fmt.Sprintf("目标地址 %q 无效，格式为 host:port、[IPv6]:port 或 UDP 端口段 host:起始-结束", t))
			} else {
				fail(w, 400, fmt.Sprintf("目标地址 %q 无效，格式为 host:port 或 [IPv6]:port", t))
			}
			return
		}
		if isRange && in.Protocol != "udp" {
			fail(w, 400, fmt.Sprintf("目标地址 %q 包含端口段，仅 UDP 规则支持目标端口段", t))
			return
		}
		var norm string
		if isRange {
			norm = net.JoinHostPort(h, fmt.Sprintf("%d-%d", startPort, endPort))
		} else {
			norm = net.JoinHostPort(h, strconv.Itoa(startPort))
		}
		normalized = append(normalized, norm)
		if ip, ipErr := netip.ParseAddr(h); ipErr == nil && policy.Denied(ip) {
			preChecked[norm] = ruleTargetHealthItem{
				Target:       norm,
				Status:       "error",
				ErrorCode:    "policy_denied",
				ErrorMessage: "目标 IP 位于管理员禁止的网段",
				CheckedAt:    nowRFC,
			}
			continue
		}
		toProbe = append(toProbe, norm)
	}
	if len(normalized) == 0 {
		fail(w, 400, "请填写 1–32 个目标地址")
		return
	}

	nodeID, nodeName, online, protoVer, err := s.pickTargetCheckNode(ctx, actor, in)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if nodeID == 0 || !online {
		writeJSON(w, 200, map[string]any{
			"probe_status": "node_offline",
			"message":      "执行转发的节点当前离线，暂无法实时检测目标连通性",
			"node_id":      nodeID,
			"node_name":    nodeName,
			"protocol":     in.Protocol,
			"shared_sni":   in.SharedSNI,
			"summary":      "pending",
			"results":      []ruleTargetHealthItem{},
		})
		return
	}
	if protoVer < int(pb.TargetHealthVersion) {
		writeJSON(w, 200, map[string]any{
			"probe_status": "upgrade_required",
			"message":      "执行节点版本较旧，请将节点升级至最新版本后再执行实时连通性检测",
			"node_id":      nodeID,
			"node_name":    nodeName,
			"protocol":     in.Protocol,
			"shared_sni":   in.SharedSNI,
			"summary":      "pending",
			"results":      []ruleTargetHealthItem{},
		})
		return
	}

	probedMap := map[string]ruleTargetHealthItem{}
	if len(toProbe) > 0 {
		req := &pb.TargetCheckRequest{
			RequestId: Secret()[:24],
			Protocol:  in.Protocol,
			SharedSni: in.SharedSNI,
			Sni:       strings.TrimSpace(in.SNI),
			Targets:   toProbe,
			RuleId:    in.RuleID,
		}
		ch, cleanup, err := s.targetChecks.enqueue(nodeID, req)
		if err != nil {
			fail(w, 429, err.Error())
			return
		}
		defer cleanup()

		timer := time.NewTimer(targetCheckWaitTimeout)
		defer timer.Stop()
		select {
		case res := <-ch:
			if res != nil {
				for _, t := range res.Targets {
					if t == nil {
						continue
					}
					ts := nowRFC
					if t.CheckedUnix > 0 {
						ts = time.Unix(t.CheckedUnix, 0).UTC().Format(time.RFC3339)
					}
					probedMap[t.Target] = ruleTargetHealthItem{
						Target:         t.Target,
						Status:         normalizeTargetHealthStatus(t.Status),
						ErrorCode:      t.ErrorCode,
						ErrorMessage:   t.ErrorMessage,
						LatencyMs:      t.LatencyMs,
						TLSWarning:     t.TlsWarning,
						TLSCertSubject: t.TlsCertSubject,
						CheckedAt:      ts,
						NodeID:         nodeID,
						NodeName:       nodeName,
					}
				}
			}
		case <-timer.C:
			writeJSON(w, 200, map[string]any{
				"probe_status": "timeout",
				"message":      "等待节点返回检测结果超时，请稍后重试",
				"node_id":      nodeID,
				"node_name":    nodeName,
				"protocol":     in.Protocol,
				"shared_sni":   in.SharedSNI,
				"summary":      "pending",
				"results":      []ruleTargetHealthItem{},
			})
			return
		case <-ctx.Done():
			return
		}
	}

	results := make([]ruleTargetHealthItem, 0, len(normalized))
	for _, target := range normalized {
		if item, ok := preChecked[target]; ok {
			item.NodeID = nodeID
			item.NodeName = nodeName
			results = append(results, item)
			continue
		}
		if item, ok := probedMap[target]; ok {
			results = append(results, item)
			continue
		}
		results = append(results, ruleTargetHealthItem{
			Target:       target,
			Status:       "unknown",
			ErrorCode:    "no_result",
			ErrorMessage: "节点未返回该目标检测结果",
			CheckedAt:    nowRFC,
			NodeID:       nodeID,
			NodeName:     nodeName,
		})
	}

	writeJSON(w, 200, map[string]any{
		"probe_status": "ok",
		"node_id":      nodeID,
		"node_name":    nodeName,
		"protocol":     in.Protocol,
		"shared_sni":   in.SharedSNI,
		"summary":      summarizeTargetHealth(results),
		"results":      results,
	})
}
