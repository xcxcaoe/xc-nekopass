package control

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Only explicitly supplied fields are changed; false and egress zero are values.
// Ownership, quotas, targets, SNI and listener settings cannot be patched here.
type RuleBatchPatch struct {
	NodeID             *int64  `json:"node_id,omitempty"`
	IngressGroupID     *int64  `json:"ingress_group_id,omitempty"`
	EgressGroupID      *int64  `json:"egress_group_id,omitempty"`
	EgressNodeID       *int64  `json:"egress_node_id,omitempty"`
	Balance            *string `json:"balance,omitempty"`
	ProxyAcceptEnabled *bool   `json:"proxy_accept_enabled,omitempty"`
	ProxySendEnabled   *bool   `json:"proxy_send_enabled,omitempty"`
}

func isSharedTLSRule(in RuleInput) bool {
	return in.TLSInboundID != 0 || (in.IngressGroupID != 0 && len(in.SNINames) > 0 && in.ListenPort == 0)
}

func (p *RuleBatchPatch) validate() error {
	if p == nil || p.NodeID == nil && p.IngressGroupID == nil && p.EgressNodeID == nil && p.EgressGroupID == nil && p.Balance == nil && p.ProxyAcceptEnabled == nil && p.ProxySendEnabled == nil {
		return errors.New("请选择至少一个需要更新的字段")
	}
	if p.NodeID != nil && p.IngressGroupID != nil {
		return errors.New("不能同时指定单入口节点与入口负载组")
	}
	if p.NodeID != nil && *p.NodeID <= 0 || p.IngressGroupID != nil && *p.IngressGroupID <= 0 || p.EgressNodeID != nil && *p.EgressNodeID < 0 || p.EgressGroupID != nil && *p.EgressGroupID < 0 || p.EgressGroupID != nil && p.EgressNodeID != nil && *p.EgressGroupID != 0 && *p.EgressNodeID != 0 {
		return errors.New("入口或出口节点无效")
	}
	if p.Balance != nil && *p.Balance != "random" && *p.Balance != "round_robin" && *p.Balance != "least_connections" {
		return errors.New("负载均衡策略无效")
	}
	return nil
}

func (p *RuleBatchPatch) applyWithTx(ctx context.Context, tx pgx.Tx, userID int64, in *RuleInput) error {
	shared := isSharedTLSRule(*in)
	if p.IngressGroupID != nil {
		changed := in.IngressGroupID != *p.IngressGroupID || in.NodeID != 0
		in.IngressGroupID = *p.IngressGroupID
		in.NodeID = 0
		in.TLSInboundID = 0
		if shared || changed {
			in.ListenPort = 0
		}
	} else if p.NodeID != nil && (*p.NodeID != in.NodeID || in.IngressGroupID != 0) {
		if shared {
			origPort := 0
			if in.TLSInboundID != 0 {
				_ = tx.QueryRow(ctx, "SELECT port FROM node_tls_inbounds WHERE id=$1", in.TLSInboundID).Scan(&origPort)
			} else if in.IngressGroupID != 0 {
				_ = tx.QueryRow(ctx, "SELECT ingress_tls_port FROM node_groups WHERE id=$1", in.IngressGroupID).Scan(&origPort)
			}
			rows, err := tx.Query(ctx, `
				SELECT t.id, t.port
				FROM node_tls_inbounds t
				JOIN user_nodes un ON un.node_id=t.node_id AND un.user_id=$1
				JOIN nodes n ON n.id=t.node_id AND n.enabled AND n.ingress_enabled
				WHERE t.node_id=$2 AND t.config->>'enabled'='true'
				ORDER BY t.id
			`, userID, *p.NodeID)
			if err != nil {
				return err
			}
			type candidate struct {
				id   int64
				port int
			}
			var candidates []candidate
			for rows.Next() {
				var c candidate
				if err = rows.Scan(&c.id, &c.port); err != nil {
					rows.Close()
					return err
				}
				candidates = append(candidates, c)
			}
			if err = rows.Err(); err != nil {
				rows.Close()
				return err
			}
			rows.Close()
			var matchedID int64
			for _, c := range candidates {
				if origPort > 0 && c.port == origPort {
					matchedID = c.id
					break
				}
			}
			if matchedID == 0 && len(candidates) == 1 {
				matchedID = candidates[0].id
			}
			if matchedID == 0 {
				return errors.New("目标节点无权限或未配置匹配的共享 TLS 入口，请先在目标节点创建共享 TLS 入站或直接切换至入口负载组")
			}
			in.NodeID = *p.NodeID
			in.IngressGroupID = 0
			in.TLSInboundID = matchedID
			in.ListenPort = 0
		} else {
			in.NodeID = *p.NodeID
			in.IngressGroupID = 0
			in.TLSInboundID = 0
			in.ListenPort = 0 // Follow the existing batch ingress-switch allocation policy.
		}
	}
	if p.EgressNodeID != nil {
		in.EgressNodeID = *p.EgressNodeID
		in.EgressGroupID = 0
	}
	if p.EgressGroupID != nil {
		in.EgressGroupID = *p.EgressGroupID
		if in.EgressGroupID != 0 {
			in.EgressNodeID = 0
		}
	}
	if p.Balance != nil {
		in.Balance = *p.Balance
	}
	if p.ProxyAcceptEnabled != nil {
		if shared {
			return errors.New("共享 TLS 入站的 Proxy Protocol 接收由管理员配置")
		}
		if !*p.ProxyAcceptEnabled {
			in.ProxyAccept = "off"
		} else if in.ProxyAccept == "" || in.ProxyAccept == "off" {
			in.ProxyAccept = "auto"
		}
	}
	if p.ProxySendEnabled != nil {
		if !*p.ProxySendEnabled {
			in.ProxySend = "off"
		} else if in.ProxySend == "" || in.ProxySend == "off" {
			in.ProxySend = "v2"
		}
	}
	return nil
}
