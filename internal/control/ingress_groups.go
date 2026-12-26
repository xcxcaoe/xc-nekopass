package control

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nekopass/nekopass/internal/groupdns"
	"github.com/nekopass/nekopass/internal/store"
	"github.com/nekopass/nekopass/internal/tlsinbound"
)

func (s *Server) ruleIngressGroups(w http.ResponseWriter, r *http.Request) {
	u := ruleActor(r)
	rows, err := s.Pool.Query(r.Context(), `SELECT g.id,g.name,g.public_address,g.ingress_tls_port,g.ingress_quic_hop_ports,g.auto_firewall,g.quic_obfs_mode,g.quic_obfs_key,g.ingress_protocol_mode,g.default_rule_balance,
 COALESCE(g.ingress_protocol_mode='udp_only' OR BOOL_OR(n.deny_tcp_ingress),false) AS deny_tcp_ingress,
 COALESCE(g.ingress_protocol_mode='tcp_only' OR BOOL_OR(n.deny_udp_ingress_creation),false) AS deny_udp_ingress_creation,
 COALESCE(BOOL_AND(n.allow_direct),false) AS allow_direct,
 COALESCE((SELECT count(*) FROM node_group_members m2 JOIN user_nodes un2 ON un2.node_id=m2.node_id AND un2.user_id=$1 JOIN nodes n2 ON n2.id=m2.node_id AND n2.enabled AND n2.ingress_enabled WHERE m2.group_id=g.id AND m2.role<>'disabled'),0) AS member_count,
 COALESCE((SELECT count(*) FROM node_group_members m2 JOIN user_nodes un2 ON un2.node_id=m2.node_id AND un2.user_id=$1 JOIN nodes n2 ON n2.id=m2.node_id AND n2.enabled AND n2.ingress_enabled WHERE m2.group_id=g.id AND m2.role<>'disabled' AND n2.last_seen>now()-interval '12 seconds'),0) AS online_count,
 COALESCE((SELECT array_agg(m2.node_id ORDER BY m2.node_id) FROM node_group_members m2 JOIN user_nodes un2 ON un2.node_id=m2.node_id AND un2.user_id=$1 JOIN nodes n2 ON n2.id=m2.node_id AND n2.enabled AND n2.ingress_enabled WHERE m2.group_id=g.id AND m2.role<>'disabled'),'{}') AS node_ids,
 COALESCE(MIN(n.port_min),1024) AS port_min,
 COALESCE(MAX(n.port_max),65535) AS port_max
 FROM node_groups g
 JOIN user_node_groups ug ON ug.group_id=g.id AND ug.user_id=$1
 JOIN node_group_members m ON m.group_id=g.id AND m.role<>'disabled'
 JOIN user_nodes un ON un.node_id=m.node_id AND un.user_id=$1
 JOIN nodes n ON n.id=m.node_id AND n.enabled AND n.ingress_enabled
 WHERE g.enabled
 GROUP BY g.id,g.name,g.public_address,g.ingress_tls_port,g.ingress_quic_hop_ports,g.auto_firewall,g.quic_obfs_mode,g.quic_obfs_key,g.ingress_protocol_mode,g.default_rule_balance,g.sort_order
 ORDER BY g.sort_order,g.id`, u.ID)
	s.sendRows(w, rows, err)
}

// syncNodesIngressProtocolModeFromGroups computes the effective TCP/UDP ingress
// permissions for nodes belonging to one or more enabled ingress/hybrid groups
// as the UNION of protocols allowed across all their groups, so assigning a node
// to both a 'both' group and a 'udp_only' group never silently disables TCP.
func syncNodesIngressProtocolModeFromGroups(ctx context.Context, tx pgx.Tx, nodeIDs []int64) error {
	if len(nodeIDs) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(nodeIDs))
	unique := make([]int64, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if id > 0 && !seen[id] {
			seen[id] = true
			unique = append(unique, id)
		}
	}
	if len(unique) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		UPDATE nodes n
		SET
			deny_tcp_ingress = NOT agg.allow_tcp,
			deny_udp_ingress_creation = NOT agg.allow_udp
		FROM (
			SELECT m.node_id,
				BOOL_OR(g.ingress_protocol_mode IN ('both', 'tcp_only')) AS allow_tcp,
				BOOL_OR(g.ingress_protocol_mode IN ('both', 'udp_only')) AS allow_udp
			FROM node_group_members m
			JOIN node_groups g ON g.id = m.group_id
			WHERE m.node_id = ANY($1::bigint[])
				AND m.role <> 'disabled'
				AND g.enabled
				AND g.group_kind IN ('ingress', 'hybrid')
			GROUP BY m.node_id
		) agg
		WHERE n.id = agg.node_id AND n.ingress_enabled`, unique)
	return err
}

func groupInstallCommand(v SystemSettings, ticket string) string {
	args := []string{
		"--panel-url", v.PanelURL,
		"--install-token", ticket,
		"--download-base", v.ReleaseBaseURL,
		"--version", v.AgentVersion,
	}
	quoted := make([]string, 0, len(args))
	for i, a := range args {
		if i%2 == 0 {
			quoted = append(quoted, a)
		} else {
			quoted = append(quoted, shellQuote(a))
		}
	}
	return "wget " + shellQuote(v.InstallerURL) + " -O nekopass-install-agent.sh && sh nekopass-install-agent.sh " + strings.Join(quoted, " ")
}

func (s *Server) nodeGroupInstallCommand(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil || id < 1 {
		fail(w, 400, "节点组 ID 无效")
		return
	}
	var in struct {
		MaxUses  int `json:"max_uses"`
		TTLHours int `json:"ttl_hours"`
	}
	if r.ContentLength > 0 {
		if !decode(w, r, &in) {
			return
		}
	}
	if in.MaxUses < 0 || in.MaxUses > 10000 || in.TTLHours < 0 || in.TTLHours > 24*30 {
		fail(w, 400, "安装凭证参数无效")
		return
	}
	if in.TTLHours == 0 {
		in.TTLHours = 24
	}
	v, e := s.readSettings(r.Context())
	if e != nil {
		s.dbError(w, e)
		return
	}
	if e = installReady(v); e != nil {
		fail(w, 409, e.Error())
		return
	}
	if strings.TrimSpace(v.PanelURL) == "" {
		fail(w, 409, "请先在系统设置中填写面板网址 (Panel URL)")
		return
	}
	var exists bool
	if e = s.Pool.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM node_groups WHERE id=$1)", id).Scan(&exists); e != nil {
		s.dbError(w, e)
		return
	}
	if !exists {
		fail(w, 404, "节点组不存在")
		return
	}
	ticket := Secret()
	cfgBytes, _ := json.Marshal(v)
	expiresAt := time.Now().UTC().Add(time.Duration(in.TTLHours) * time.Hour)
	if _, e = s.Pool.Exec(r.Context(), `INSERT INTO node_group_install_tickets(token_hash,group_id,expires_at,max_uses,config) VALUES($1,$2,$3,$4,$5)`, Hash(ticket), id, expiresAt, in.MaxUses, cfgBytes); e != nil {
		s.dbError(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{
		"command":    groupInstallCommand(v, ticket),
		"expires_at": expiresAt.Format(time.RFC3339),
		"max_uses":   in.MaxUses,
	})
}

func (s *Server) redeemGroupInstall(ctx context.Context, tx pgx.Tx, r *http.Request, token, currentToken string) (map[string]any, int, string, error) {
	var groupID int64
	var maxUses, useCount int
	var data []byte
	e := tx.QueryRow(ctx, `SELECT group_id,max_uses,use_count,config FROM node_group_install_tickets WHERE token_hash=$1 AND expires_at>now() FOR UPDATE`, Hash(token)).Scan(&groupID, &maxUses, &useCount, &data)
	if e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return nil, 401, "安装凭证已使用、已过期或不存在", nil
		}
		return nil, 500, "", e
	}
	var v SystemSettings
	if e = json.Unmarshal(data, &v); e != nil {
		return nil, 500, "", e
	}
	if v.InstallerURL == "" {
		if live, err := s.readSettings(ctx); err == nil {
			v = live
		}
	}

	var groupName, groupKind, groupProtocolMode string
	var tlsPort int
	var groupTLSOnly bool
	if e = tx.QueryRow(ctx, "SELECT name,ingress_tls_port,tls_inbound_only,group_kind,ingress_protocol_mode FROM node_groups WHERE id=$1 FOR UPDATE", groupID).Scan(&groupName, &tlsPort, &groupTLSOnly, &groupKind, &groupProtocolMode); e != nil {
		return nil, 500, "", e
	}
	groupDenyTCP, groupDenyUDP, _ := flagsFromIngressProtocolMode(groupProtocolMode)
	syncGroupMode := groupKind == "ingress" || (groupKind == "hybrid" && groupProtocolMode != "both")

	// Idempotent re-run or smooth onboarding on an already registered node.
	if currentToken != "" {
		var existingID int64
		var existingHash, existingToken string
		err := tx.QueryRow(ctx, `SELECT n.id,n.token_hash,n.token FROM nodes n WHERE n.token_hash=$1 FOR UPDATE`, Hash(currentToken)).Scan(&existingID, &existingHash, &existingToken)
		if err == nil && subtle.ConstantTimeCompare([]byte(Hash(currentToken)), []byte(existingHash)) == 1 {
			var alreadyMember bool
			if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM node_group_members WHERE group_id=$1 AND node_id=$2)", groupID, existingID).Scan(&alreadyMember); e != nil {
				return nil, 500, "", e
			}
			if !alreadyMember && maxUses > 0 && useCount >= maxUses {
				return nil, 409, "节点组安装凭证已达到最大使用次数", nil
			}
			if _, e = tx.Exec(ctx, "UPDATE nodes SET enabled=true,ingress_enabled=true,tls_inbound_only=(tls_inbound_only OR $2) WHERE id=$1", existingID, tlsPort > 0 && groupTLSOnly); e != nil {
				return nil, 500, "", e
			}
			if _, e = tx.Exec(ctx, `INSERT INTO node_group_members(group_id,node_id,weight,role) VALUES($1,$2,1,'active') ON CONFLICT DO NOTHING`, groupID, existingID); e != nil {
				return nil, 500, "", e
			}
			if syncGroupMode {
				if e = syncNodesIngressProtocolModeFromGroups(ctx, tx, []int64{existingID}); e != nil {
					return nil, 500, "", e
				}
			}
			if tlsPort > 0 {
				if e = ensureNodeTLSInboundPort(ctx, tx, existingID, tlsPort); e != nil {
					return nil, 500, "", e
				}
			}
			if e = ensureIngressGroupTunnelLinks(ctx, tx, groupID); e != nil {
				return nil, 500, "", e
			}
			if _, e = tx.Exec(ctx, `INSERT INTO rule_usage(node_id,rule_id,user_id)
				SELECT $1,r.id,r.user_id FROM rules r WHERE r.ingress_group_id=$2 ON CONFLICT DO NOTHING`, existingID, groupID); e != nil {
				return nil, 500, "", e
			}
			if !alreadyMember {
				if _, e = tx.Exec(ctx, "UPDATE node_group_install_tickets SET use_count=use_count+1 WHERE token_hash=$1", Hash(token)); e != nil {
					return nil, 500, "", e
				}
				if e = store.New(tx).BumpRevision(ctx); e != nil {
					return nil, 500, "", e
				}
			}
			if existingToken == "" {
				existingToken = currentToken
			}
			if e = tx.Commit(ctx); e != nil {
				return nil, 500, "", e
			}
			return map[string]any{"node_id": existingID, "server": controlInstallServer(v), "token": existingToken, "version": v.AgentVersion, "download_base": v.ReleaseBaseURL}, 200, "", nil
		}
	}

	if maxUses > 0 && useCount >= maxUses {
		return nil, 409, "节点组安装凭证已达到最大使用次数", nil
	}

	ip := strings.TrimSpace(s.clientIP(r))
	if parsed := net.ParseIP(ip); parsed == nil {
		ip = ""
	}

	// OS-rebuild recovery: if a freshly reinstalled machine from the same IP re-runs
	// the group install command and matches a unique offline member in this group,
	// reuse that node identity so the new Agent recovers cleanly via RestoreState
	// instead of leaving a duplicate offline zombie node.
	if currentToken == "" && ip != "" {
		rows, qErr := tx.Query(ctx, `SELECT n.id, n.token
			FROM node_group_members m
			JOIN nodes n ON n.id=m.node_id
			LEFT JOIN node_ip_state st ON st.node_id=n.id
			WHERE m.group_id=$1
			 AND (n.last_seen IS NULL OR n.last_seen<now()-interval '15 seconds')
			 AND (n.public_address=$2 OR st.ipv4=$2 OR st.ipv6=$2)
			ORDER BY n.id LIMIT 2`, groupID, ip)
		if qErr != nil {
			return nil, 500, "", qErr
		}
		type offlineMatch struct {
			id    int64
			token string
		}
		var matches []offlineMatch
		for rows.Next() {
			var m offlineMatch
			if scanErr := rows.Scan(&m.id, &m.token); scanErr == nil {
				matches = append(matches, m)
			}
		}
		rows.Close()
		if len(matches) == 1 {
			reuseID := matches[0].id
			reuseToken := matches[0].token
			if reuseToken == "" {
				reuseToken = Secret()
				if _, e = tx.Exec(ctx, "UPDATE nodes SET token=$2,token_hash=$3 WHERE id=$1", reuseID, reuseToken, Hash(reuseToken)); e != nil {
					return nil, 500, "", e
				}
			}
			if _, e = tx.Exec(ctx, "UPDATE nodes SET enabled=true,ingress_enabled=true,tls_inbound_only=(tls_inbound_only OR $2) WHERE id=$1", reuseID, tlsPort > 0 && groupTLSOnly); e != nil {
				return nil, 500, "", e
			}
			if syncGroupMode {
				if e = syncNodesIngressProtocolModeFromGroups(ctx, tx, []int64{reuseID}); e != nil {
					return nil, 500, "", e
				}
			}
			if tlsPort > 0 {
				if e = ensureNodeTLSInboundPort(ctx, tx, reuseID, tlsPort); e != nil {
					return nil, 500, "", e
				}
			}
			if e = ensureIngressGroupTunnelLinks(ctx, tx, groupID); e != nil {
				return nil, 500, "", e
			}
			if _, e = tx.Exec(ctx, `INSERT INTO rule_usage(node_id,rule_id,user_id)
				SELECT $1,r.id,r.user_id FROM rules r WHERE r.ingress_group_id=$2 ON CONFLICT DO NOTHING`, reuseID, groupID); e != nil {
				return nil, 500, "", e
			}
			if _, e = tx.Exec(ctx, "UPDATE node_group_install_tickets SET use_count=use_count+1 WHERE token_hash=$1", Hash(token)); e != nil {
				return nil, 500, "", e
			}
			if e = store.New(tx).BumpRevision(ctx); e != nil {
				return nil, 500, "", e
			}
			if e = tx.Commit(ctx); e != nil {
				return nil, 500, "", e
			}
			return map[string]any{"node_id": reuseID, "server": controlInstallServer(v), "token": reuseToken, "version": v.AgentVersion, "download_base": v.ReleaseBaseURL}, 200, "", nil
		}
	}

	nodeToken := Secret()
	nodeName := fmt.Sprintf("%s-%s", groupName, ip)
	if ip == "" {
		nodeName = fmt.Sprintf("%s-node-%d", groupName, useCount+1)
	}
	if len(nodeName) > 64 {
		nodeName = nodeName[:64]
	}
	// Ensure unique node name if an IP reconnects or reinstalls.
	var nameExists bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE name=$1)", nodeName).Scan(&nameExists); e != nil {
		return nil, 500, "", e
	}
	if nameExists {
		nodeName = fmt.Sprintf("%s-%d", nodeName, time.Now().Unix()%10000)
	}

	var nodeID int64
	if e = tx.QueryRow(ctx, `INSERT INTO nodes(name,public_address,enabled,ingress_enabled,allow_direct,tls_inbound_only,deny_tcp_ingress,deny_udp_ingress_creation,token,token_hash) VALUES($1,$2,true,true,true,$3,$4,$5,$6,$7) RETURNING id`, nodeName, ip, tlsPort > 0 && groupTLSOnly, syncGroupMode && groupDenyTCP, syncGroupMode && groupDenyUDP, nodeToken, Hash(nodeToken)).Scan(&nodeID); e != nil {
		return nil, 500, "", e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO node_group_members(group_id,node_id,weight,role) VALUES($1,$2,1,'active') ON CONFLICT DO NOTHING`, groupID, nodeID); e != nil {
		return nil, 500, "", e
	}
	if tlsPort > 0 {
		if e = ensureNodeTLSInboundPort(ctx, tx, nodeID, tlsPort); e != nil {
			return nil, 500, "", e
		}
	}
	if e = ensureIngressGroupTunnelLinks(ctx, tx, groupID); e != nil {
		return nil, 500, "", e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO rule_usage(node_id,rule_id,user_id)
		SELECT $1,r.id,r.user_id FROM rules r WHERE r.ingress_group_id=$2 ON CONFLICT DO NOTHING`, nodeID, groupID); e != nil {
		return nil, 500, "", e
	}
	if _, e = tx.Exec(ctx, "UPDATE node_group_install_tickets SET use_count=use_count+1 WHERE token_hash=$1", Hash(token)); e != nil {
		return nil, 500, "", e
	}
	if e = store.New(tx).BumpRevision(ctx); e != nil {
		return nil, 500, "", e
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, 500, "", e
	}
	return map[string]any{"node_id": nodeID, "server": controlInstallServer(v), "token": nodeToken, "version": v.AgentVersion, "download_base": v.ReleaseBaseURL}, 200, "", nil
}

func ensureNodeTLSInboundPort(ctx context.Context, tx pgx.Tx, nodeID int64, port int) error {
	if port < 1 || port > 65535 {
		return nil
	}
	var exists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM node_tls_inbounds WHERE node_id=$1 AND port=$2)", nodeID, port).Scan(&exists); err != nil {
		return err
	}
	if exists {
		_, err := tx.Exec(ctx, "UPDATE node_tls_inbounds SET config = jsonb_set(config, '{enabled}', 'true'::jsonb) WHERE node_id=$1 AND port=$2 AND COALESCE(config->>'enabled','false')<>'true'", nodeID, port)
		return err
	}
	cfg, _ := json.Marshal(map[string]any{
		"name":                      strconv.Itoa(port),
		"port":                      port,
		"enabled":                   true,
		"allowed_sni":               []string{},
		"proxy_accept":              "off",
		"max_handshakes":            128,
		"default_rule_id":           0,
		"reject_empty_sni":          true,
		"unknown_sni_action":        "reject",
		"handshake_timeout_seconds": 5,
	})
	_, err := tx.Exec(ctx, "INSERT INTO node_tls_inbounds(node_id,config,port) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", nodeID, cfg, port)
	return err
}

func ensureIngressGroupTLSInbounds(ctx context.Context, tx pgx.Tx, groupID int64, port int) error {
	if port < 1 || port > 65535 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT m.node_id FROM node_group_members m JOIN nodes n ON n.id=m.node_id WHERE m.group_id=$1 AND m.role<>'disabled' AND n.ingress_enabled`, groupID)
	if err != nil {
		return err
	}
	var nodeIDs []int64
	for rows.Next() {
		var nid int64
		if err = rows.Scan(&nid); err != nil {
			rows.Close()
			return err
		}
		nodeIDs = append(nodeIDs, nid)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, nid := range nodeIDs {
		if err = ensureNodeTLSInboundPort(ctx, tx, nid, port); err != nil {
			return err
		}
	}
	return nil
}

func cleanupOrphanGroupTLSInbounds(ctx context.Context, tx pgx.Tx, nodeIDs []int64, ports []int) error {
	if len(nodeIDs) == 0 || len(ports) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `DELETE FROM node_tls_inbounds t
		WHERE t.node_id = ANY($1::bigint[])
		 AND t.port = ANY($2::integer[])
		 AND (t.config->>'name') = t.port::text
		 AND NOT EXISTS(SELECT 1 FROM rules r WHERE r.tls_inbound_id = t.id)
		 AND NOT EXISTS(
		  SELECT 1 FROM node_group_members m
		  JOIN node_groups g ON g.id = m.group_id
		  WHERE m.node_id = t.node_id AND m.role <> 'disabled' AND g.enabled AND g.ingress_tls_port = t.port
		 )`, nodeIDs, ports)
	return err
}

func ensureIngressGroupTunnelLinks(ctx context.Context, tx pgx.Tx, groupID int64) error {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT m.node_id, target.egress_id
		FROM node_group_members m
		JOIN nodes n ON n.id=m.node_id AND n.ingress_enabled
		JOIN (
			SELECT r.egress_node_id AS egress_id FROM rules r WHERE r.ingress_group_id=$1 AND r.egress_node_id IS NOT NULL
			UNION
			SELECT em.node_id AS egress_id FROM rules r JOIN node_group_members em ON em.group_id=r.egress_group_id AND em.role<>'disabled' WHERE r.ingress_group_id=$1 AND r.egress_group_id IS NOT NULL
		) target ON target.egress_id<>m.node_id
		JOIN nodes en ON en.id=target.egress_id AND en.tunnel_exit_enabled
		WHERE m.group_id=$1 AND m.role<>'disabled'
	`, groupID)
	if err != nil {
		return err
	}
	type pair struct{ in, out int64 }
	var pairs []pair
	for rows.Next() {
		var p pair
		if err = rows.Scan(&p.in, &p.out); err != nil {
			rows.Close()
			return err
		}
		pairs = append(pairs, p)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, p := range pairs {
		if _, err = tx.Exec(ctx, "INSERT INTO node_tunnel_links(ingress_node_id,egress_node_id,token) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", p.in, p.out, Secret()); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) nodeGroupDNS(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, valid := resourceID(w, r)
	if !valid || id == 0 {
		fail(w, 400, "节点组 ID 无效")
		return
	}
	var cfgBytes, statusBytes []byte
	if e := s.Pool.QueryRow(r.Context(), "SELECT dns_config,dns_status FROM node_groups WHERE id=$1", id).Scan(&cfgBytes, &statusBytes); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			fail(w, 404, "节点组不存在")
		} else {
			s.dbError(w, e)
		}
		return
	}
	var cfg groupdns.Config
	_ = json.Unmarshal(cfgBytes, &cfg)
	cfg.Normalize()
	var st groupdns.Status
	_ = json.Unmarshal(statusBytes, &st)
	writeJSON(w, 200, map[string]any{"config": cfg.Masked(), "status": st})
}

func (s *Server) saveNodeGroupDNS(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, valid := resourceID(w, r)
	if !valid || id == 0 {
		fail(w, 400, "节点组 ID 无效")
		return
	}
	var in groupdns.Config
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	var oldBytes []byte
	if e := s.Pool.QueryRow(ctx, "SELECT dns_config FROM node_groups WHERE id=$1", id).Scan(&oldBytes); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			fail(w, 404, "节点组不存在")
		} else {
			s.dbError(w, e)
		}
		return
	}
	var old groupdns.Config
	_ = json.Unmarshal(oldBytes, &old)
	if in.Token == "" {
		in.Token = old.Token
	}
	if in.SecretKey == "" {
		in.SecretKey = old.SecretKey
	}
	in.HasToken = false
	in.HasSecretKey = false
	in.Normalize()
	if err := in.Validate(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	savedBytes, _ := json.Marshal(in)
	if _, e := s.Pool.Exec(ctx, "UPDATE node_groups SET dns_config=$2 WHERE id=$1", id, savedBytes); e != nil {
		s.dbError(w, e)
		return
	}
	if in.Enabled {
		_ = s.syncSingleGroupDNS(ctx, id)
	}
	s.nodeGroupDNS(w, r)
}

func (s *Server) syncNodeGroupDNS(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, valid := resourceID(w, r)
	if !valid || id == 0 {
		fail(w, 400, "节点组 ID 无效")
		return
	}
	if err := s.syncSingleGroupDNS(r.Context(), id); err != nil {
		fail(w, 400, err.Error())
		return
	}
	s.nodeGroupDNS(w, r)
}

func (s *Server) RunGroupDNSSync(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.syncAllEnabledGroupDNS(ctx)
		}
	}
}

func (s *Server) syncAllEnabledGroupDNS(ctx context.Context) {
	rows, err := s.Pool.Query(ctx, "SELECT id FROM node_groups WHERE enabled AND COALESCE(dns_config->>'enabled','false')='true'")
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if err := s.syncSingleGroupDNS(ctx, id); err != nil {
			slog.Warn("group dns sync failed", "group_id", id, "error", err)
		}
	}
}

func (s *Server) syncSingleGroupDNS(ctx context.Context, groupID int64) error {
	var cfgBytes []byte
	if err := s.Pool.QueryRow(ctx, "SELECT dns_config FROM node_groups WHERE id=$1", groupID).Scan(&cfgBytes); err != nil {
		return err
	}
	var cfg groupdns.Config
	_ = json.Unmarshal(cfgBytes, &cfg)
	cfg.Normalize()
	if !cfg.Enabled {
		return errors.New("节点组 DNS 自动同步未启用")
	}
	cutoff := time.Now().UTC().Add(-time.Duration(cfg.OfflineSeconds) * time.Second)
	rows, err := s.Pool.Query(ctx, `
		SELECT n.name, m.role, n.public_address, COALESCE(st.ipv4,''), COALESCE(st.ipv6,''),
		 COALESCE((ir.config->>'enabled')='true', false) AS probe_enabled,
		 COALESCE(ir.status->>'state', '') AS probe_state,
		 COALESCE((ir.status->>'reachable')::boolean, true) AS probe_reachable
		FROM node_group_members m
		JOIN nodes n ON n.id=m.node_id
		LEFT JOIN node_ip_state st ON st.node_id=n.id
		LEFT JOIN node_ip_recovery ir ON ir.node_id=n.id
		WHERE m.group_id=$1 AND m.role<>'disabled' AND n.enabled AND n.ingress_enabled AND n.last_seen>$2
		ORDER BY n.id
	`, groupID, cutoff)
	if err != nil {
		return err
	}
	type candidate struct {
		name string
		role string
		pub  string
		ip4  string
		ip6  string
	}
	var primary, standby []candidate
	var excludedNames []string
	unhealthy := 0
	for rows.Next() {
		var c candidate
		var probeEnabled, probeReachable bool
		var probeState string
		if err = rows.Scan(&c.name, &c.role, &c.pub, &c.ip4, &c.ip6, &probeEnabled, &probeState, &probeReachable); err != nil {
			rows.Close()
			return err
		}
		if probeEnabled && (probeState == "unreachable" || probeState == "changing" || probeState == "waiting" || (!probeReachable && probeState != "" && probeState != "disabled" && probeState != "checking" && probeState != "pending")) {
			unhealthy++
			excludedNames = append(excludedNames, c.name)
			continue
		}
		if c.role == "standby" {
			standby = append(standby, c)
		} else {
			primary = append(primary, c)
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	selected := primary
	standbyFallback := false
	if len(selected) == 0 && len(standby) > 0 {
		selected = standby
		standbyFallback = true
	}

	var v4s, v6s []string
	seenV4, seenV6 := map[string]bool{}, map[string]bool{}
	online := len(selected)
	for _, c := range selected {
		if p4 := net.ParseIP(strings.TrimSpace(c.ip4)); p4 != nil && p4.To4() != nil {
			s4 := p4.String()
			if !seenV4[s4] {
				seenV4[s4] = true
				v4s = append(v4s, s4)
			}
		} else if pp := net.ParseIP(strings.TrimSpace(c.pub)); pp != nil && pp.To4() != nil {
			s4 := pp.String()
			if !seenV4[s4] {
				seenV4[s4] = true
				v4s = append(v4s, s4)
			}
		}
		if p6 := net.ParseIP(strings.TrimSpace(c.ip6)); p6 != nil && p6.To4() == nil {
			s6 := p6.String()
			if !seenV6[s6] {
				seenV6[s6] = true
				v6s = append(v6s, s6)
			}
		} else if pp := net.ParseIP(strings.TrimSpace(c.pub)); pp != nil && pp.To4() == nil {
			s6 := pp.String()
			if !seenV6[s6] {
				seenV6[s6] = true
				v6s = append(v6s, s6)
			}
		}
	}

	if !cfg.IPv4 {
		v4s = nil
	}
	if !cfg.IPv6 {
		v6s = nil
	}

	st := groupdns.Status{
		OnlineNodes:     online,
		IPv4:            v4s,
		IPv6:            v6s,
		SyncedUnix:      time.Now().Unix(),
		StandbyFallback: standbyFallback,
		UnhealthyNodes:  unhealthy,
		ExcludedNames:   excludedNames,
	}
	if online == 0 {
		st.State = "skipped"
		if unhealthy > 0 {
			st.Error = fmt.Sprintf("当前无健康入口节点（已自动摘除 %d 台连通性异常节点：%s），已跳过同步以防清空解析", unhealthy, strings.Join(excludedNames, "、"))
		} else {
			st.Error = "当前无在线入口节点，已跳过同步以防清空解析"
		}
		sb, _ := json.Marshal(st)
		_, _ = s.Pool.Exec(ctx, "UPDATE node_groups SET dns_status=$2 WHERE id=$1", groupID, sb)
		return errors.New(st.Error)
	}
	if len(v4s) == 0 && len(v6s) == 0 {
		st.State = "skipped"
		st.Error = "当前在线入口节点尚未上报有效的 IPv4/IPv6 地址，已跳过同步"
		sb, _ := json.Marshal(st)
		_, _ = s.Pool.Exec(ctx, "UPDATE node_groups SET dns_status=$2 WHERE id=$1", groupID, sb)
		return errors.New(st.Error)
	}
	if err := groupdns.Sync(ctx, cfg, v4s, v6s); err != nil {
		st.State = "error"
		st.Error = err.Error()
		sb, _ := json.Marshal(st)
		_, _ = s.Pool.Exec(ctx, "UPDATE node_groups SET dns_status=$2 WHERE id=$1", groupID, sb)
		return err
	}
	st.State = "ok"
	sb, _ := json.Marshal(st)
	_, _ = s.Pool.Exec(ctx, "UPDATE node_groups SET dns_status=$2 WHERE id=$1", groupID, sb)
	return nil
}

func validateAndPrepareIngressGroupRule(ctx context.Context, tx pgx.Tx, in *RuleInput, id, oldIngressGroupID int64, oldProtocol string) error {
	var groupEnabled bool
	var tlsPort int
	var groupProtocolMode string
	err := tx.QueryRow(ctx, `
		SELECT g.enabled, g.ingress_tls_port, g.ingress_protocol_mode
		FROM node_groups g
		JOIN user_node_groups ug ON ug.group_id=g.id AND ug.user_id=$1
		WHERE g.id=$2
	`, in.UserID, in.IngressGroupID).Scan(&groupEnabled, &tlsPort, &groupProtocolMode)
	if err != nil || !groupEnabled {
		return errors.New("入口节点组不存在或用户无权使用")
	}

	var memberCount, portMin, portMax int
	var anyDenyTCP, anyDenyUDP, anyTLSOnly, allDirect bool
	err = tx.QueryRow(ctx, `
		SELECT count(*),
		 COALESCE(MAX(n.port_min),1024),
		 COALESCE(MIN(n.port_max),65535),
		 COALESCE(BOOL_OR(n.deny_tcp_ingress),false),
		 COALESCE(BOOL_OR(n.deny_udp_ingress_creation),false),
		 COALESCE(BOOL_OR(n.tls_inbound_only),false),
		 COALESCE(BOOL_AND(n.allow_direct),false)
		FROM node_group_members m
		JOIN user_nodes un ON un.node_id=m.node_id AND un.user_id=$1
		JOIN nodes n ON n.id=m.node_id AND n.enabled AND n.ingress_enabled
		WHERE m.group_id=$2 AND m.role<>'disabled'
	`, in.UserID, in.IngressGroupID).Scan(&memberCount, &portMin, &portMax, &anyDenyTCP, &anyDenyUDP, &anyTLSOnly, &allDirect)
	if err != nil {
		return err
	}
	if memberCount == 0 {
		return errors.New("入口节点组内没有可用的在线/授权入口节点")
	}
	if (groupProtocolMode == "tcp_only" || anyDenyUDP) && in.Protocol == "udp" && !(id != 0 && oldIngressGroupID == in.IngressGroupID && oldProtocol == "udp") {
		return errors.New("此入口组当前为「仅转发 TCP」模式，禁止新增 UDP 入站规则")
	}
	if (groupProtocolMode == "udp_only" || anyDenyTCP) && in.Protocol == "tcp" && !(id != 0 && oldIngressGroupID == in.IngressGroupID && oldProtocol == "tcp") {
		return errors.New("此入口组当前为「仅转发 UDP」模式，禁止新增 TCP 入站规则")
	}

	if in.EgressGroupID != 0 {
		var egressOK bool
		if err = tx.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM user_node_groups ug
				JOIN node_groups g ON g.id=ug.group_id AND g.enabled
				JOIN node_group_members em ON em.group_id=g.id AND em.role<>'disabled'
				JOIN nodes en ON en.id=em.node_id AND en.enabled AND en.tunnel_exit_enabled
				JOIN user_nodes un ON un.node_id=en.id AND un.user_id=$1
				WHERE ug.user_id=$1 AND ug.group_id=$2
				 AND ($3='udp' OR en.tunnel_protocol NOT IN ('plain_udp','dtls_udp','random_udp'))
				 AND EXISTS(
				  SELECT 1 FROM node_group_members im
				  JOIN user_nodes iun ON iun.node_id=im.node_id AND iun.user_id=$1
				  JOIN nodes inn ON inn.id=im.node_id AND inn.enabled AND inn.ingress_enabled
				  WHERE im.group_id=$4 AND im.role<>'disabled' AND inn.id<>en.id
				 )
			)
		`, in.UserID, in.EgressGroupID, in.Protocol, in.IngressGroupID).Scan(&egressOK); err != nil {
			return err
		}
		if !egressOK {
			return errors.New("出口节点组无权限、没有可用出口或不支持当前转发类型")
		}
	} else if in.EgressNodeID == 0 {
		if !allDirect {
			return errors.New("入口组内存在不允许直转的节点，请选择出口节点或出口组")
		}
	} else {
		var exitOK bool
		var mode string
		if err = tx.QueryRow(ctx, `
			SELECT n.enabled AND n.tunnel_exit_enabled, n.tunnel_protocol
			FROM nodes n
			JOIN user_nodes u ON u.node_id=n.id AND u.user_id=$2
			WHERE n.id=$1
		`, in.EgressNodeID, in.UserID).Scan(&exitOK, &mode); err != nil || !exitOK {
			return errors.New("出口节点不可用或用户无权使用")
		}
		if mode == "plain_udp" || mode == "dtls_udp" || mode == "random_udp" {
			if in.Protocol != "udp" {
				return errors.New("raw(udp) 出口只支持 UDP 转发")
			}
		}
		if _, err = tx.Exec(ctx, `
			INSERT INTO node_tunnel_links(ingress_node_id,egress_node_id,token)
			SELECT m.node_id, $2, $3
			FROM node_group_members m
			JOIN nodes n ON n.id=m.node_id AND n.ingress_enabled
			WHERE m.group_id=$1 AND m.role<>'disabled' AND m.node_id<>$2
			ON CONFLICT DO NOTHING
		`, in.IngressGroupID, in.EgressNodeID, Secret()); err != nil {
			return err
		}
	}

	if len(in.SNINames) > 0 && in.ListenPort == 0 {
		if tlsPort < 1 || tlsPort > 65535 {
			return errors.New("该入口组未配置统一 TLS / QUIC 入站端口，请先在节点组设置共享防扫描端口")
		}
		if err = ensureIngressGroupTLSInbounds(ctx, tx, in.IngressGroupID, tlsPort); err != nil {
			return err
		}
		if in.Protocol == "udp" {
			var udpPortBusy bool
			if err = tx.QueryRow(ctx, `
				SELECT EXISTS(
					SELECT 1 FROM node_group_members m
					JOIN nodes n ON n.id=m.node_id AND n.ingress_enabled
					WHERE m.group_id=$1 AND m.role<>'disabled'
					 AND (
					  EXISTS(SELECT 1 FROM rule_ports rp WHERE rp.node_id=m.node_id AND rp.protocol='udp' AND rp.listen_port=$3 AND COALESCE(rp.rule_id,0)<>$2)
					  OR (n.tunnel_exit_enabled AND n.tunnel_listen_port=$3 AND n.tunnel_protocol IN ('plain_udp','dtls_udp','random_udp','tls_h3'))
					 )
				)
			`, in.IngressGroupID, id, tlsPort).Scan(&udpPortBusy); err != nil {
				return err
			}
			if udpPortBusy {
				return errors.New("该入口组的共享 UDP/QUIC 端口已被组内节点的普通 UDP 规则或 UDP 隧道占用")
			}
		}
		var sniConflict bool
		if err = tx.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM rules r
				WHERE r.id<>$1 AND r.listen_port=0 AND r.protocol=$5
				 AND (r.sni_names ?| $3::text[])
				 AND (
				  r.ingress_group_id=$2
				  OR EXISTS(
				   SELECT 1 FROM node_group_members m1
				   JOIN node_group_members m2 ON m2.node_id=m1.node_id AND m2.role<>'disabled'
				   JOIN node_groups g2 ON g2.id=m2.group_id AND g2.enabled AND g2.ingress_tls_port=$4
				   WHERE m1.group_id=$2 AND m1.role<>'disabled' AND m2.group_id=r.ingress_group_id
				  )
				  OR EXISTS(
				   SELECT 1 FROM node_group_members m1
				   JOIN node_tls_inbounds ti ON ti.id=r.tls_inbound_id AND ti.node_id=m1.node_id AND ti.port=$4
				   WHERE m1.group_id=$2 AND m1.role<>'disabled'
				  )
				 )
			)
		`, id, in.IngressGroupID, in.SNINames, tlsPort, in.Protocol).Scan(&sniConflict); err != nil {
			return err
		}
		if sniConflict {
			return errors.New("SNI 域名与入口组内已有同协议规则冲突")
		}
		return nil
	}

	if anyTLSOnly && in.Protocol == "tcp" {
		return errors.New("入口组内存在仅允许共享 TLS 入站的节点，请使用共享 TLS SNI 模式或关闭该限制")
	}
	if portMin > portMax {
		return errors.New("入口组内节点可用端口范围没有交集")
	}
	if in.ListenPort != 0 && (in.ListenPort < portMin || in.ListenPort > portMax) {
		return fmt.Errorf("监听端口须在入口组节点允许范围交集 %d–%d 内", portMin, portMax)
	}
	if in.ListenPort == 0 {
		if err = tx.QueryRow(ctx, `
			SELECT p FROM generate_series($3::integer,$4::integer) p
			WHERE NOT EXISTS(
				SELECT 1 FROM node_group_members m
				JOIN nodes n ON n.id=m.node_id AND n.ingress_enabled
				WHERE m.group_id=$1 AND m.role<>'disabled'
				 AND (
				  EXISTS(SELECT 1 FROM rule_ports rp WHERE rp.node_id=m.node_id AND rp.listen_port=p AND COALESCE(rp.rule_id,0)<>$2 AND rp.protocol=$5)
				  OR (n.tunnel_exit_enabled AND n.tunnel_listen_port=p)
				 )
			)
			ORDER BY random() LIMIT 1
		`, in.IngressGroupID, id, portMin, portMax, in.Protocol).Scan(&in.ListenPort); err != nil {
			return errors.New("入口组内没有可统一分配的空闲端口")
		}
	} else {
		var portConflict bool
		if err = tx.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM node_group_members m
				JOIN nodes n ON n.id=m.node_id AND n.ingress_enabled
				WHERE m.group_id=$1 AND m.role<>'disabled'
				 AND (
				  EXISTS(SELECT 1 FROM rule_ports rp WHERE rp.node_id=m.node_id AND rp.listen_port=$3 AND COALESCE(rp.rule_id,0)<>$2 AND rp.protocol=$4)
				  OR (n.tunnel_exit_enabled AND n.tunnel_listen_port=$3)
				 )
			)
		`, in.IngressGroupID, id, in.ListenPort, in.Protocol).Scan(&portConflict); err != nil {
			return err
		}
		if portConflict {
			return errors.New("指定端口在入口组部分节点上已被占用")
		}
		if in.Protocol == "udp" {
			var quicConflict bool
			if err = tx.QueryRow(ctx, `
				SELECT EXISTS(
					SELECT 1 FROM node_group_members m
					JOIN nodes n ON n.id=m.node_id AND n.ingress_enabled
					WHERE m.group_id=$1 AND m.role<>'disabled'
					 AND EXISTS(
					  SELECT 1 FROM rules r
					  WHERE r.id<>$2 AND r.protocol='udp' AND r.listen_port=0
					   AND (
					    (r.tls_inbound_id IS NOT NULL AND EXISTS(SELECT 1 FROM node_tls_inbounds ti WHERE ti.id=r.tls_inbound_id AND ti.node_id=m.node_id AND ti.port=$3))
					    OR (r.ingress_group_id IS NOT NULL AND EXISTS(SELECT 1 FROM node_group_members m2 JOIN node_groups g2 ON g2.id=m2.group_id AND g2.enabled AND g2.ingress_tls_port=$3 WHERE m2.group_id=r.ingress_group_id AND m2.node_id=m.node_id AND m2.role<>'disabled'))
					   )
					 )
				)
			`, in.IngressGroupID, id, in.ListenPort).Scan(&quicConflict); err != nil {
				return err
			}
			if quicConflict {
				return errors.New("指定端口已被入口组节点的共享 QUIC/UDP SNI 入站占用")
			}
			var hopConflict bool
			if hopConflict, err = udpPortInQUICHopOnGroup(ctx, tx, in.IngressGroupID, in.ListenPort); err != nil {
				return err
			}
			if hopConflict {
				return errors.New("指定端口已被入口组节点的共享 QUIC 跳跃端口段占用")
			}
		}
	}
	return nil
}

func inferIngressGroupDefaultsFromNodes(ctx context.Context, tx pgx.Tx, nodeIDs []int64, currentAddr string, currentPort int) (string, int, error) {
	if len(nodeIDs) == 0 {
		return currentAddr, currentPort, nil
	}
	addr, port := currentAddr, currentPort
	if addr == "" {
		rows, err := tx.Query(ctx, "SELECT public_address FROM nodes WHERE id=ANY($1::bigint[]) AND public_address<>'' ORDER BY id", nodeIDs)
		if err != nil {
			return addr, port, err
		}
		for rows.Next() {
			var pub string
			if rows.Scan(&pub) == nil {
				pub = strings.TrimSpace(pub)
				if pub != "" && net.ParseIP(pub) == nil {
					addr = pub
					break
				}
			}
		}
		rows.Close()
	}
	if port == 0 {
		var inferred int
		err := tx.QueryRow(ctx, `
			SELECT ti.port FROM rules r
			JOIN node_tls_inbounds ti ON ti.id=r.tls_inbound_id
			WHERE r.node_id=ANY($1::bigint[]) AND r.ingress_group_id IS NULL AND ti.port>0
			ORDER BY r.id LIMIT 1
		`, nodeIDs).Scan(&inferred)
		if err == nil && inferred > 0 {
			port = inferred
		} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return addr, port, err
		}
	}
	return addr, port, nil
}

func migrateMemberRulesToIngressGroup(ctx context.Context, tx pgx.Tx, groupID int64, nodeIDs []int64) (int, error) {
	if len(nodeIDs) == 0 {
		return 0, nil
	}
	var pubAddr, groupKind string
	var tlsPort int
	var tlsOnly bool
	var allowedRaw []byte
	if err := tx.QueryRow(ctx, "SELECT public_address,ingress_tls_port,tls_inbound_only,group_kind,allowed_sni FROM node_groups WHERE id=$1 FOR UPDATE", groupID).Scan(&pubAddr, &tlsPort, &tlsOnly, &groupKind, &allowedRaw); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, errors.New("节点组不存在")
		}
		return 0, err
	}
	if groupKind == "egress" {
		return 0, errors.New("出口负载组不支持迁移入口转发规则")
	}

	newAddr, newPort, err := inferIngressGroupDefaultsFromNodes(ctx, tx, nodeIDs, pubAddr, tlsPort)
	if err != nil {
		return 0, err
	}
	if newAddr != pubAddr || newPort != tlsPort {
		pubAddr = newAddr
		tlsPort = newPort
		if _, err = tx.Exec(ctx, "UPDATE node_groups SET public_address=$2,ingress_tls_port=$3 WHERE id=$1", groupID, pubAddr, tlsPort); err != nil {
			return 0, err
		}
		if tlsPort > 0 {
			if err = ensureIngressGroupTLSInbounds(ctx, tx, groupID, tlsPort); err != nil {
				return 0, err
			}
		}
	}

	var allowedSNI []string
	_ = json.Unmarshal(allowedRaw, &allowedSNI)
	allowCfg := tlsinbound.Config{AllowedSNI: allowedSNI}

	type pendingRule struct {
		id           int64
		userID       int64
		protocol     string
		listenPort   int
		tlsInboundID int64
		sniNames     []string
	}
	rows, err := tx.Query(ctx, `
		SELECT r.id, r.user_id, r.protocol, r.listen_port, COALESCE(r.tls_inbound_id, 0), r.sni_names
		FROM rules r
		WHERE r.node_id = ANY($1::bigint[]) AND r.ingress_group_id IS NULL
		ORDER BY r.id
		FOR UPDATE
	`, nodeIDs)
	if err != nil {
		return 0, err
	}
	var list []pendingRule
	for rows.Next() {
		var item pendingRule
		var rawSNI []byte
		if err = rows.Scan(&item.id, &item.userID, &item.protocol, &item.listenPort, &item.tlsInboundID, &rawSNI); err != nil {
			rows.Close()
			return 0, err
		}
		_ = json.Unmarshal(rawSNI, &item.sniNames)
		list = append(list, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	if len(list) == 0 {
		return 0, nil
	}

	var portMin, portMax int
	if err = tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(n.port_min),1024), COALESCE(MIN(n.port_max),65535)
		FROM node_group_members m
		JOIN nodes n ON n.id=m.node_id AND n.enabled AND n.ingress_enabled
		WHERE m.group_id=$1 AND m.role<>'disabled'
	`, groupID).Scan(&portMin, &portMax); err != nil {
		return 0, err
	}

	migrated := 0
	for _, r := range list {
		// Ensure the rule owner (and their plan, if any) keeps access to this ingress group.
		if _, err = tx.Exec(ctx, `
			INSERT INTO plan_node_groups(plan_id, group_id)
			SELECT plan_id, $2 FROM users WHERE id=$1 AND plan_id IS NOT NULL
			ON CONFLICT DO NOTHING
		`, r.userID, groupID); err != nil {
			return 0, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO user_node_groups(user_id, group_id) VALUES($1, $2) ON CONFLICT DO NOTHING`, r.userID, groupID); err != nil {
			return 0, err
		}

		if r.tlsInboundID > 0 {
			if tlsPort < 1 || tlsPort > 65535 {
				return 0, errors.New("请先为入口负载组设置共享 TLS 端口（如 443）")
			}
			for _, sni := range r.sniNames {
				if !allowCfg.Allows(sni) {
					return 0, fmt.Errorf("迁移规则 #%d (SNI: %s) 失败：SNI 不在入口负载组允许的白名单范围内", r.id, sni)
				}
			}
			var conflictID int64
			err = tx.QueryRow(ctx, `
				SELECT r2.id FROM rules r2
				WHERE r2.id <> $1 AND r2.listen_port = 0 AND r2.protocol = $5
				 AND (r2.sni_names ?| $3::text[])
				 AND (
				  r2.ingress_group_id = $2
				  OR EXISTS(
				   SELECT 1 FROM node_group_members m1
				   JOIN node_group_members m2 ON m2.node_id = m1.node_id AND m2.role <> 'disabled'
				   JOIN node_groups g2 ON g2.id = m2.group_id AND g2.enabled AND g2.ingress_tls_port = $4
				   WHERE m1.group_id = $2 AND m1.role <> 'disabled' AND m2.group_id = r2.ingress_group_id
				  )
				  OR EXISTS(
				   SELECT 1 FROM node_group_members m1
				   JOIN node_tls_inbounds ti2 ON ti2.id = r2.tls_inbound_id AND ti2.node_id = m1.node_id AND ti2.port = $4
				   WHERE m1.group_id = $2 AND m1.role <> 'disabled'
				  )
				 )
				ORDER BY r2.id LIMIT 1
			`, r.id, groupID, r.sniNames, tlsPort, r.protocol).Scan(&conflictID)
			if err == nil && conflictID > 0 {
				return 0, fmt.Errorf("迁移规则 #%d (SNI: %s) 失败：与规则 #%d 存在相同 SNI 冲突，请先删除重复规则后再迁移", r.id, strings.Join(r.sniNames, ", "), conflictID)
			}
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return 0, err
			}
			if _, err = tx.Exec(ctx, `
				UPDATE rules
				SET node_id=NULL, ingress_group_id=$2, tls_inbound_id=NULL, listen_port=0, config_revision=(SELECT value+1 FROM revision WHERE id=1)
				WHERE id=$1
			`, r.id, groupID); err != nil {
				return 0, err
			}
		} else {
			if tlsOnly && r.protocol == "tcp" {
				return 0, fmt.Errorf("规则 #%d 为普通 TCP 端口规则，当前入口负载组已开启防扫描「仅允许共享 TLS SNI 入站」，请先转为共享 TLS 规则或在高级选项中关闭该限制", r.id)
			}
			if portMin > portMax || r.listenPort < portMin || r.listenPort > portMax {
				return 0, fmt.Errorf("迁移规则 #%d 失败：端口 %d 超出入口负载组成员允许的端口交集 %d–%d", r.id, r.listenPort, portMin, portMax)
			}
			var portConflict bool
			if err = tx.QueryRow(ctx, `
				SELECT EXISTS(
					SELECT 1 FROM node_group_members m
					JOIN nodes n ON n.id=m.node_id AND n.ingress_enabled
					WHERE m.group_id=$1 AND m.role<>'disabled'
					 AND (
					  EXISTS(SELECT 1 FROM rule_ports rp WHERE rp.node_id=m.node_id AND rp.listen_port=$3 AND COALESCE(rp.rule_id,0)<>$2 AND rp.protocol=$4)
					  OR (n.tunnel_exit_enabled AND n.tunnel_listen_port=$3)
					 )
				)
			`, groupID, r.id, r.listenPort, r.protocol).Scan(&portConflict); err != nil {
				return 0, err
			}
			if portConflict {
				return 0, fmt.Errorf("迁移规则 #%d 失败：监听端口 %d 在负载组其他节点上已被占用", r.id, r.listenPort)
			}
			if _, err = tx.Exec(ctx, `
				UPDATE rules
				SET node_id=NULL, ingress_group_id=$2, config_revision=(SELECT value+1 FROM revision WHERE id=1)
				WHERE id=$1
			`, r.id, groupID); err != nil {
				return 0, err
			}
		}
		migrated++
	}

	if migrated > 0 {
		if tlsPort > 0 {
			if err = ensureIngressGroupTLSInbounds(ctx, tx, groupID, tlsPort); err != nil {
				return 0, err
			}
		}
		if err = ensureIngressGroupTunnelLinks(ctx, tx, groupID); err != nil {
			return 0, err
		}
		if _, err = tx.Exec(ctx, `
			INSERT INTO rule_usage(node_id, rule_id, user_id)
			SELECT m.node_id, r.id, r.user_id FROM rules r
			JOIN node_group_members m ON m.group_id = r.ingress_group_id AND m.role <> 'disabled'
			JOIN nodes n ON n.id = m.node_id AND n.ingress_enabled
			WHERE r.ingress_group_id = $1
			ON CONFLICT DO NOTHING
		`, groupID); err != nil {
			return 0, err
		}
		if _, err = tx.Exec(ctx, `
			UPDATE nodes SET config_revision=(SELECT value+1 FROM revision WHERE id=1)
			WHERE id IN (SELECT node_id FROM node_group_members WHERE group_id=$1)
		`, groupID); err != nil {
			return 0, err
		}
	}
	return migrated, nil
}

func checkGroupMemberSNIConflicts(ctx context.Context, tx pgx.Tx, groupID int64) error {
	var enabled bool
	var tlsPort int
	if err := tx.QueryRow(ctx, "SELECT enabled, ingress_tls_port FROM node_groups WHERE id=$1", groupID).Scan(&enabled, &tlsPort); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if !enabled || tlsPort < 1 || tlsPort > 65535 {
		return nil
	}
	var r1ID, r2ID int64
	err := tx.QueryRow(ctx, `
		WITH member_nodes AS (
			SELECT m.node_id
			FROM node_group_members m
			JOIN nodes n ON n.id = m.node_id AND n.enabled AND n.ingress_enabled
			WHERE m.group_id = $1 AND m.role <> 'disabled'
		),
		node_port_rules AS (
			SELECT mn.node_id, r.id AS rule_id, r.protocol, r.sni_names
			FROM member_nodes mn
			JOIN node_tls_inbounds ti ON ti.node_id = mn.node_id AND ti.port = $2
			JOIN rules r ON r.tls_inbound_id = ti.id AND r.protocol IN ('tcp','udp')
			UNION ALL
			SELECT mn.node_id, r.id AS rule_id, r.protocol, r.sni_names
			FROM member_nodes mn
			JOIN node_group_members gm ON gm.node_id = mn.node_id AND gm.role <> 'disabled'
			JOIN node_groups g ON g.id = gm.group_id AND g.enabled AND g.ingress_tls_port = $2
			JOIN rules r ON r.ingress_group_id = g.id AND r.listen_port = 0 AND r.protocol IN ('tcp','udp')
		)
		SELECT a.rule_id, b.rule_id
		FROM node_port_rules a
		JOIN node_port_rules b ON a.node_id = b.node_id AND a.protocol = b.protocol AND a.rule_id < b.rule_id
		WHERE a.sni_names ?| ARRAY(SELECT jsonb_array_elements_text(b.sni_names))
		ORDER BY a.rule_id, b.rule_id
		LIMIT 1
	`, groupID, tlsPort).Scan(&r1ID, &r2ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("节点组内存在同端口重复 SNI 冲突（规则 #%d 与规则 #%d），请勾选「自动迁移现有单机规则」或先清理重复 SNI 规则", r1ID, r2ID)
}

func (s *Server) migrateNodeGroupRules(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, valid := resourceID(w, r)
	if !valid || id == 0 {
		fail(w, 400, "节点组 ID 无效")
		return
	}
	ctx := r.Context()
	tx, err := s.ruleTx(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer tx.Rollback(ctx)

	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM node_groups WHERE id=$1)", id).Scan(&exists); err != nil {
		s.dbError(w, err)
		return
	}
	if !exists {
		fail(w, 404, "节点组不存在")
		return
	}
	rows, err := tx.Query(ctx, "SELECT node_id FROM node_group_members WHERE group_id=$1 AND role<>'disabled' ORDER BY node_id", id)
	if err != nil {
		s.dbError(w, err)
		return
	}
	var nodeIDs []int64
	for rows.Next() {
		var nid int64
		if err = rows.Scan(&nid); err != nil {
			rows.Close()
			s.dbError(w, err)
			return
		}
		nodeIDs = append(nodeIDs, nid)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		s.dbError(w, err)
		return
	}
	rows.Close()

	migrated, err := migrateMemberRulesToIngressGroup(ctx, tx, id, nodeIDs)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	if err = checkGroupMemberSNIConflicts(ctx, tx, id); err != nil {
		fail(w, 409, err.Error())
		return
	}
	if err = finishRules(ctx, tx); err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "migrated_count": migrated})
}
