package control

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/tlsinbound"
	"net/http"
)

func (s *Server) tlsInbounds(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := resourceID(w, r)
	if !ok {
		return
	}
	var name string
	var only bool
	var version int
	if err := s.Pool.QueryRow(r.Context(), "SELECT name,tls_inbound_only,protocol_version FROM nodes WHERE id=$1", id).Scan(&name, &only, &version); err != nil {
		fail(w, 404, "节点不存在")
		return
	}
	rows, err := s.Pool.Query(r.Context(), `SELECT t.id,t.node_id,t.config,(SELECT count(*) FROM rules WHERE tls_inbound_id=t.id) rule_count FROM node_tls_inbounds t WHERE node_id=$1 ORDER BY t.id`, id)
	if err != nil {
		s.dbError(w, err)
		return
	}
	values, err := pgx.CollectRows(rows, pgx.RowToMap)
	if err != nil {
		s.dbError(w, err)
		return
	}
	candidates, err := s.Pool.Query(r.Context(), "SELECT r.id,r.name,r.tls_inbound_id FROM rules r JOIN users u ON u.id=r.user_id WHERE r.node_id=$1 AND u.is_admin AND r.tls_inbound_id IS NOT NULL", id)
	if err != nil {
		s.dbError(w, err)
		return
	}
	defaults, err := pgx.CollectRows(candidates, pgx.RowToMap)
	if err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"node_id": id, "node_name": name, "tls_only": only, "protocol_version": version, "inbounds": values, "default_rules": defaults})
}
func (s *Server) saveTLSInbound(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	node, ok := resourceID(w, r)
	if !ok {
		return
	}
	var in struct {
		ID     int64             `json:"id"`
		Config tlsinbound.Config `json:"config"`
	}
	in.Config = tlsinbound.DefaultConfig()
	if !decode(w, r, &in) {
		return
	}
	if in.ID < 0 {
		fail(w, 400, "入口标识无效")
		return
	}
	if err := in.Config.Normalize(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	ctx := r.Context()
	tx, err := s.ruleTx(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	var exists int64
	if err = tx.QueryRow(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", node).Scan(&exists); err != nil {
		fail(w, 404, "节点不存在")
		return
	}
	cfg := in.Config
	if cfg.ProxyAccept != "off" {
		settings, e := readSystemSettings(ctx, tx)
		if e != nil {
			s.dbError(w, e)
			return
		}
		if len(settings.ProxyTrustedCIDRs) == 0 {
			fail(w, 400, "请先配置 PROXY Protocol 信任来源")
			return
		}
	}
	if in.ID != 0 {
		if err = tx.QueryRow(ctx, "SELECT id FROM node_tls_inbounds WHERE id=$1 AND node_id=$2 FOR UPDATE", in.ID, node).Scan(&exists); err != nil {
			fail(w, 404, "共享 TLS 入口不存在")
			return
		}
	}
	var collision bool
	err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1 AND tunnel_exit_enabled AND tunnel_listen_port=$2 AND tunnel_protocol NOT IN ('plain_udp','dtls_udp','random_udp')) OR EXISTS(SELECT 1 FROM rule_ports WHERE node_id=$1 AND protocol='tcp' AND listen_port=$2 AND COALESCE(tls_inbound_id,0)<>$3)", node, cfg.Port, in.ID).Scan(&collision)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if collision {
		fail(w, 409, "端口已被转发规则、隧道或其他 TLS 入口占用")
		return
	}
	if cfg.QUICHopPorts != "" {
		hopPorts, _, hopErr := tlsinbound.ParseQUICHopPorts(cfg.QUICHopPorts, cfg.Port)
		if hopErr != nil {
			fail(w, 400, hopErr.Error())
			return
		}
		if len(hopPorts) > 0 {
			busy, busyErr := udpPortsBusyOnNodes(ctx, tx, []int64{node}, hopPorts, 0)
			if busyErr != nil {
				s.dbError(w, busyErr)
				return
			}
			if busy {
				fail(w, 409, "QUIC 跳跃端口范围内存在已被普通 UDP 规则或 UDP 隧道占用的端口")
				return
			}
		}
	}
	if cfg.DefaultRuleID != 0 {
		var valid bool
		err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rules r JOIN users u ON u.id=r.user_id WHERE r.id=$1 AND r.node_id=$2 AND r.tls_inbound_id=$3 AND u.is_admin)", cfg.DefaultRuleID, node, in.ID).Scan(&valid)
		if err != nil || !valid {
			fail(w, 400, "默认规则须为当前共享入口下的管理员规则")
			return
		}
	}
	// Allowlist edits must not silently invalidate existing registered names.
	check, err := tx.Query(ctx, "SELECT name FROM rule_sni_names WHERE tls_inbound_id=$1", in.ID)
	if err != nil {
		s.dbError(w, err)
		return
	}
	var names []string
	for check.Next() {
		var value string
		if err = check.Scan(&value); err != nil {
			break
		}
		names = append(names, value)
	}
	if err == nil {
		err = check.Err()
	}
	check.Close()
	if err != nil {
		s.dbError(w, err)
		return
	}
	for _, name := range names {
		if !cfg.Allows(name) {
			fail(w, 409, "新允许范围未覆盖已有规则的 SNI，请先调整规则")
			return
		}
	}
	data, _ := json.Marshal(cfg)
	if in.ID == 0 {
		var count int
		if err = tx.QueryRow(ctx, "SELECT count(*) FROM node_tls_inbounds WHERE node_id=$1", node).Scan(&count); err != nil {
			s.dbError(w, err)
			return
		}
		if count >= 64 {
			fail(w, 400, "单节点最多配置 64 个共享 TLS 入口")
			return
		}
		err = tx.QueryRow(ctx, "INSERT INTO node_tls_inbounds(node_id,config,port) VALUES($1,$2,$3) RETURNING id", node, data, cfg.Port).Scan(&in.ID)
		if err != nil {
			fail(w, 409, "共享入口端口冲突")
			return
		}
	}
	_, err = tx.Exec(ctx, "UPDATE node_tls_inbounds SET config=$2,port=$3,generation=generation+1 WHERE id=$1", in.ID, data, cfg.Port)
	if err != nil {
		fail(w, 409, "共享入口端口冲突")
		return
	}
	if err = touchTLSInboundNode(ctx, tx, node); err != nil {
		s.dbError(w, err)
		return
	}
	if err = finishRules(ctx, tx); err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": in.ID})
}
func (s *Server) deleteTLSInbound(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	node, ok := resourceID(w, r)
	if !ok {
		return
	}
	var in struct {
		ID int64 `json:"id"`
	}
	if !decode(w, r, &in) {
		return
	}
	tx, err := s.ruleTx(r.Context())
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer tx.Rollback(r.Context())
	var count int
	if err = tx.QueryRow(r.Context(), "SELECT count(*) FROM rules WHERE tls_inbound_id=$1", in.ID).Scan(&count); err != nil {
		s.dbError(w, err)
		return
	}
	if count > 0 {
		fail(w, 409, "请先删除或迁移使用该共享入口的规则")
		return
	}
	tag, err := tx.Exec(r.Context(), "DELETE FROM node_tls_inbounds WHERE id=$1 AND node_id=$2", in.ID, node)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 404, "入口不存在")
		return
	}
	if err = touchTLSInboundNode(r.Context(), tx, node); err != nil {
		s.dbError(w, err)
		return
	}
	if err = finishRules(r.Context(), tx); err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
func (s *Server) tlsInboundPolicy(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := resourceID(w, r)
	if !ok {
		return
	}
	var in struct {
		TLSOnly bool `json:"tls_only"`
	}
	if !decode(w, r, &in) {
		return
	}
	tx, err := s.ruleTx(r.Context())
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer tx.Rollback(r.Context())
	tag, err := tx.Exec(r.Context(), "UPDATE nodes SET tls_inbound_only=$2 WHERE id=$1", id, in.TLSOnly)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 404, "节点不存在")
		return
	}
	if err = touchTLSInboundNode(r.Context(), tx, id); err != nil {
		s.dbError(w, err)
		return
	}
	if err = finishRules(r.Context(), tx); err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
func (s *Server) tlsInboundChoices(w http.ResponseWriter, r *http.Request) {
	u := ruleActor(r)
	rows, err := s.Pool.Query(r.Context(), `SELECT t.id,t.node_id,t.port,COALESCE(t.config->>'quic_hop_ports','') AS quic_hop_ports,COALESCE(t.config->>'quic_obfs_mode','off') AS quic_obfs_mode,COALESCE(t.config->>'quic_obfs_key','') AS quic_obfs_key,t.config->>'name' name,t.config->'allowed_sni' allowed_sni FROM node_tls_inbounds t JOIN user_nodes un ON un.node_id=t.node_id AND un.user_id=$1 JOIN nodes n ON n.id=t.node_id WHERE n.ingress_enabled AND t.config->>'enabled'='true' ORDER BY t.id`, u.ID)
	if err != nil {
		s.dbError(w, err)
		return
	}
	values, err := pgx.CollectRows(rows, pgx.RowToMap)
	if err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, values)
}
func appendTLSInboundControl(ctx context.Context, tx pgx.Tx, node int64, out *pb.ControlMessage) error {
	if err := tx.QueryRow(ctx, "SELECT tls_inbound_only FROM nodes WHERE id=$1", node).Scan(&out.Node.TlsInboundOnly); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT t.id,t.config,
		COALESCE((SELECT r.id FROM rules r JOIN users u ON u.id=r.user_id WHERE r.id=(t.config->>'default_rule_id')::bigint AND r.tls_inbound_id=t.id AND u.is_admin),0),
		COALESCE((SELECT r.id FROM node_groups g
		 JOIN node_group_members m ON m.group_id=g.id AND m.node_id=t.node_id AND m.role<>'disabled'
		 JOIN rules r ON r.id=g.default_rule_id AND r.ingress_group_id=g.id AND r.listen_port=0 AND r.protocol='tcp'
		 JOIN users u ON u.id=r.user_id AND u.is_admin
		 WHERE g.enabled AND g.ingress_tls_port=t.port AND g.default_rule_id IS NOT NULL
		 ORDER BY g.id LIMIT 1),0),
		COALESCE((SELECT g.allow_empty_sni FROM node_groups g
		 JOIN node_group_members m ON m.group_id=g.id AND m.node_id=t.node_id AND m.role<>'disabled'
		 WHERE g.enabled AND g.ingress_tls_port=t.port AND g.default_rule_id IS NOT NULL
		 ORDER BY g.id LIMIT 1),false),
		COALESCE((SELECT g.allowed_sni FROM node_groups g
		 JOIN node_group_members m ON m.group_id=g.id AND m.node_id=t.node_id AND m.role<>'disabled'
		 WHERE g.enabled AND g.ingress_tls_port=t.port AND jsonb_array_length(g.allowed_sni)>0
		 ORDER BY g.id LIMIT 1),'[]'::jsonb),
		COALESCE((SELECT g.ingress_quic_hop_ports FROM node_groups g
		 JOIN node_group_members m ON m.group_id=g.id AND m.node_id=t.node_id AND m.role<>'disabled'
		 WHERE g.enabled AND g.ingress_tls_port=t.port AND g.ingress_quic_hop_ports<>''
		 ORDER BY g.id LIMIT 1),''),
		COALESCE((SELECT g.quic_obfs_mode FROM node_groups g
		 JOIN node_group_members m ON m.group_id=g.id AND m.node_id=t.node_id AND m.role<>'disabled'
		 WHERE g.enabled AND g.ingress_tls_port=t.port AND g.quic_obfs_mode<>'off'
		 ORDER BY g.id LIMIT 1),'off'),
		COALESCE((SELECT g.quic_obfs_key FROM node_groups g
		 JOIN node_group_members m ON m.group_id=g.id AND m.node_id=t.node_id AND m.role<>'disabled'
		 WHERE g.enabled AND g.ingress_tls_port=t.port AND g.quic_obfs_mode<>'off'
		 ORDER BY g.id LIMIT 1),''),
		COALESCE((SELECT g.probe_ban_threshold FROM node_groups g
		 JOIN node_group_members m ON m.group_id=g.id AND m.node_id=t.node_id AND m.role<>'disabled'
		 WHERE g.enabled AND g.ingress_tls_port=t.port AND g.probe_ban_threshold>0
		 ORDER BY g.id LIMIT 1),0),
		COALESCE((SELECT g.probe_ban_seconds FROM node_groups g
		 JOIN node_group_members m ON m.group_id=g.id AND m.node_id=t.node_id AND m.role<>'disabled'
		 WHERE g.enabled AND g.ingress_tls_port=t.port AND g.probe_ban_threshold>0
		 ORDER BY g.id LIMIT 1),600)
		FROM node_tls_inbounds t WHERE t.node_id=$1 ORDER BY t.id`, node)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, defaultRule, groupDefaultRule int64
		var groupAllowEmpty bool
		var raw, groupAllowedRaw []byte
		var groupHopPorts, groupObfsMode, groupObfsKey string
		var groupBanThreshold, groupBanSeconds int
		if err = rows.Scan(&id, &raw, &defaultRule, &groupDefaultRule, &groupAllowEmpty, &groupAllowedRaw, &groupHopPorts, &groupObfsMode, &groupObfsKey, &groupBanThreshold, &groupBanSeconds); err != nil {
			return err
		}
		cfg := tlsinbound.DefaultConfig()
		if err = json.Unmarshal(raw, &cfg); err != nil {
			return err
		}
		if err = cfg.Normalize(); err != nil {
			return err
		}
		rejectEmpty := cfg.RejectEmptySNI
		if defaultRule == 0 && groupDefaultRule > 0 {
			defaultRule = groupDefaultRule
			if groupAllowEmpty {
				rejectEmpty = false
			}
		}
		allowedSNI := cfg.AllowedSNI
		if len(allowedSNI) == 0 && len(groupAllowedRaw) > 2 {
			var gAllowed []string
			if json.Unmarshal(groupAllowedRaw, &gAllowed) == nil && len(gAllowed) > 0 {
				allowedSNI = gAllowed
			}
		}
		hopPorts := cfg.QUICHopPorts
		if hopPorts == "" && groupHopPorts != "" {
			if _, norm, err := tlsinbound.ParseQUICHopPorts(groupHopPorts, cfg.Port); err == nil {
				hopPorts = norm
			}
		}
		obfsMode := cfg.QUICObfsMode
		obfsKey := cfg.QUICObfsKey
		if (obfsMode == "" || obfsMode == "off") && groupObfsMode != "" && groupObfsMode != "off" && len(groupObfsKey) >= 4 {
			obfsMode = groupObfsMode
			obfsKey = groupObfsKey
		}
		banThreshold := cfg.ProbeBanThreshold
		banSeconds := cfg.ProbeBanSeconds
		if banThreshold == 0 && groupBanThreshold > 0 {
			banThreshold = groupBanThreshold
			banSeconds = groupBanSeconds
		}
		out.Node.TlsInbounds = append(out.Node.TlsInbounds, &pb.SharedTLSInbound{
			Id:                      id,
			Port:                    int32(cfg.Port),
			Enabled:                 cfg.Enabled,
			AllowedSni:              allowedSNI,
			RejectEmptySni:          rejectEmpty,
			DefaultRuleId:           defaultRule,
			ProxyAccept:             cfg.ProxyAccept,
			MaxHandshakes:           int32(cfg.MaxHandshakes),
			HandshakeTimeoutSeconds: int32(cfg.HandshakeTimeoutSeconds),
			Passthrough:             true,
			QuicHopPorts:            hopPorts,
			QuicObfsMode:            obfsMode,
			QuicObfsKey:             obfsKey,
			ProbeBanThreshold:       int32(banThreshold),
			ProbeBanSeconds:         int32(banSeconds),
		})
	}
	return rows.Err()
}
func validateTLSRule(ctx context.Context, tx pgx.Tx, in *RuleInput, id int64) error {
	var only bool
	if err := tx.QueryRow(ctx, "SELECT tls_inbound_only FROM nodes WHERE id=$1", in.NodeID).Scan(&only); err != nil {
		return err
	}
	if in.TLSInboundID == 0 {
		if only && in.Protocol == "tcp" {
			return errors.New("此入口仅允许共享 TLS 入站规则")
		}
		if in.Protocol == "udp" && in.ListenPort > 0 {
			var quicConflict bool
			if err := tx.QueryRow(ctx, `
				SELECT EXISTS(
					SELECT 1 FROM rules r
					WHERE r.id<>$1 AND r.protocol='udp' AND r.listen_port=0
					 AND (
					  (r.tls_inbound_id IS NOT NULL AND EXISTS(SELECT 1 FROM node_tls_inbounds ti WHERE ti.id=r.tls_inbound_id AND ti.node_id=$2 AND ti.port=$3))
					  OR (r.ingress_group_id IS NOT NULL AND EXISTS(SELECT 1 FROM node_group_members m JOIN node_groups g ON g.id=m.group_id AND g.enabled AND g.ingress_tls_port=$3 WHERE m.group_id=r.ingress_group_id AND m.node_id=$2 AND m.role<>'disabled'))
					 )
				)
			`, id, in.NodeID, in.ListenPort).Scan(&quicConflict); err != nil {
				return err
			}
			if quicConflict {
				return errors.New("监听端口已被当前节点的共享 QUIC/UDP SNI 入站占用")
			}
			hopConflict, err := udpPortInQUICHopOnNodes(ctx, tx, []int64{in.NodeID}, in.ListenPort)
			if err != nil {
				return err
			}
			if hopConflict {
				return errors.New("监听端口已被当前节点的共享 QUIC 跳跃端口段占用")
			}
		}
		return nil
	}
	var raw []byte
	if err := tx.QueryRow(ctx, "SELECT config FROM node_tls_inbounds WHERE id=$1 AND node_id=$2", in.TLSInboundID, in.NodeID).Scan(&raw); err != nil {
		return errors.New("共享 TLS 入口不存在或不属于当前节点")
	}
	var cfg tlsinbound.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	if !cfg.Enabled && id == 0 {
		return errors.New("共享 TLS 入口已关闭")
	}
	for _, name := range in.SNINames {
		if !cfg.Allows(name) {
			return errors.New("SNI 不在管理员允许范围内")
		}

	}
	if in.Protocol == "udp" && cfg.Port > 0 {
		var udpPortBusy bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM rule_ports rp
				WHERE rp.node_id=$1 AND rp.protocol='udp' AND rp.listen_port=$2 AND COALESCE(rp.rule_id,0)<>$3
			) OR EXISTS(
				SELECT 1 FROM nodes n
				WHERE n.id=$1 AND n.tunnel_exit_enabled AND n.tunnel_listen_port=$2
				 AND n.tunnel_protocol IN ('plain_udp','dtls_udp','random_udp','tls_h3')
			)
		`, in.NodeID, cfg.Port, id).Scan(&udpPortBusy); err != nil {
			return err
		}
		if udpPortBusy {
			return errors.New("该共享入口的 UDP 端口已被普通 UDP 转发规则或 UDP 隧道占用")
		}
	}
	if len(in.SNINames) > 0 && cfg.Port > 0 {
		var conflict bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM rules r
				WHERE r.id<>$1 AND r.protocol=$5 AND (r.sni_names ?| $3::text[])
				 AND (
				  (r.tls_inbound_id IS NOT NULL AND EXISTS(
				   SELECT 1 FROM node_tls_inbounds ti WHERE ti.id=r.tls_inbound_id AND ti.node_id=$2 AND ti.port=$4
				  ))
				  OR (r.ingress_group_id IS NOT NULL AND r.listen_port=0 AND EXISTS(
				   SELECT 1 FROM node_group_members m
				   JOIN node_groups g ON g.id=m.group_id AND g.enabled AND g.ingress_tls_port=$4
				   WHERE m.group_id=r.ingress_group_id AND m.node_id=$2 AND m.role<>'disabled'
				  ))
				 )
			)
		`, id, in.NodeID, in.SNINames, cfg.Port, in.Protocol).Scan(&conflict); err != nil {
			return err
		}
		if conflict {
			return errors.New("SNI 域名与当前节点或所属入口负载组已有同协议规则冲突")
		}
	}
	return nil
}
func touchTLSInboundNode(ctx context.Context, tx pgx.Tx, node int64) error {
	if _, err := tx.Exec(ctx, "UPDATE nodes SET config_revision=(SELECT value+1 FROM revision WHERE id=1) WHERE id=$1", node); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE rules SET config_revision=(SELECT value+1 FROM revision WHERE id=1) WHERE node_id=$1", node)
	return err
}

func udpPortsBusyOnNodes(ctx context.Context, tx pgx.Tx, nodeIDs []int64, ports []int, ignoreRuleID int64) (bool, error) {
	if len(nodeIDs) == 0 || len(ports) == 0 {
		return false, nil
	}
	portArr := make([]int32, len(ports))
	for i, p := range ports {
		portArr[i] = int32(p)
	}
	var busy bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM rule_ports rp
			WHERE rp.node_id=ANY($1::bigint[]) AND rp.protocol='udp' AND rp.listen_port=ANY($2::integer[]) AND COALESCE(rp.rule_id,0)<>$3
		) OR EXISTS(
			SELECT 1 FROM nodes n
			WHERE n.id=ANY($1::bigint[]) AND n.tunnel_exit_enabled AND n.tunnel_listen_port=ANY($2::integer[])
			 AND n.tunnel_protocol IN ('plain_udp','dtls_udp','random_udp','tls_h3')
		)
	`, nodeIDs, portArr, ignoreRuleID).Scan(&busy)
	return busy, err
}

func udpPortInQUICHopOnNodes(ctx context.Context, tx pgx.Tx, nodeIDs []int64, port int) (bool, error) {
	if len(nodeIDs) == 0 || port <= 0 {
		return false, nil
	}
	rows, err := tx.Query(ctx, `
		SELECT t.port, COALESCE(t.config->>'quic_hop_ports','')
		FROM node_tls_inbounds t
		WHERE t.node_id=ANY($1::bigint[]) AND COALESCE(t.config->>'quic_hop_ports','')<>''
		UNION ALL
		SELECT g.ingress_tls_port, g.ingress_quic_hop_ports
		FROM node_group_members m
		JOIN node_groups g ON g.id=m.group_id AND g.enabled
		WHERE m.node_id=ANY($1::bigint[]) AND m.role<>'disabled' AND g.ingress_tls_port>0 AND g.ingress_quic_hop_ports<>''
	`, nodeIDs)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var basePort int
		var spec string
		if err = rows.Scan(&basePort, &spec); err != nil {
			return false, err
		}
		extras, _, parseErr := tlsinbound.ParseQUICHopPorts(spec, basePort)
		if parseErr != nil {
			continue
		}
		for _, p := range extras {
			if p == port {
				return true, nil
			}
		}
	}
	return false, rows.Err()
}

func udpPortInQUICHopOnGroup(ctx context.Context, tx pgx.Tx, groupID int64, port int) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT m.node_id FROM node_group_members m JOIN nodes n ON n.id=m.node_id AND n.ingress_enabled WHERE m.group_id=$1 AND m.role<>'disabled'`, groupID)
	if err != nil {
		return false, err
	}
	var nodeIDs []int64
	for rows.Next() {
		var nid int64
		if err = rows.Scan(&nid); err != nil {
			rows.Close()
			return false, err
		}
		nodeIDs = append(nodeIDs, nid)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return false, err
	}
	return udpPortInQUICHopOnNodes(ctx, tx, nodeIDs, port)
}
