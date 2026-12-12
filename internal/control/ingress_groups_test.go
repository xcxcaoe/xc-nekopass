package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

func TestGroupInstallAndMultiIngressMultiEgressBroadcast(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()

	if _, err := f.p.Exec(ctx, `UPDATE site_settings SET config = config || '{"panel_url":"https://panel.example.com","agent_host":"panel.example.com","agent_port":9443,"installer_url":"https://github.com/xcxcaoe/xc-nekopass/releases/latest/download/install-agent.sh","release_base_url":"https://github.com/xcxcaoe/xc-nekopass/releases/download"}'::jsonb WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	var inGroupID, outGroupID int64
	if err := f.p.QueryRow(ctx, "INSERT INTO node_groups(name,public_address,ingress_tls_port) VALUES($1,'entry.example.com',8443) RETURNING id", Secret()).Scan(&inGroupID); err != nil {
		t.Fatal(err)
	}
	if err := f.p.QueryRow(ctx, "INSERT INTO node_groups(name) VALUES($1) RETURNING id", Secret()).Scan(&outGroupID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.p.Exec(ctx, "INSERT INTO user_node_groups(user_id,group_id) VALUES($1,$2),($1,$3) ON CONFLICT DO NOTHING", f.user, inGroupID, outGroupID); err != nil {
		t.Fatal(err)
	}

	var exit1, exit2 int64
	for i, ex := range []*int64{&exit1, &exit2} {
		if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,enabled,ingress_enabled,tunnel_exit_enabled,tunnel_protocol,tunnel_listen_port,tunnel_public_host,protocol_version) VALUES($1,$2,true,false,true,'plain_tcp',$3,$4,34) RETURNING id",
			Secret(), Secret(), 26000+i, fmt.Sprintf("exit%d.example.com", i+1)).Scan(ex); err != nil {
			t.Fatal(err)
		}
		if _, err := f.p.Exec(ctx, "INSERT INTO node_group_members(group_id,node_id,weight,role) VALUES($1,$2,1,'active')", outGroupID, *ex); err != nil {
			t.Fatal(err)
		}
	}

	cmdRes := f.request(f.admin, fmt.Sprintf("admin/node-groups/%d/install-command", inGroupID), "POST", map[string]any{})
	securityStatus(t, cmdRes, 200)
	var cmdBody struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(cmdRes.Body.Bytes(), &cmdBody); err != nil || !strings.Contains(cmdBody.Command, "--install-token ") {
		t.Fatalf("unexpected group install command: %s (%v)", cmdBody.Command, err)
	}
	parts := strings.Split(cmdBody.Command, "--install-token ")
	token := strings.Trim(strings.Fields(parts[1])[0], "'\"")

	// Redeem twice from two different ingress IPs.
	var in1, in2 int64
	for i, ip := range []string{"198.51.100.10", "198.51.100.11"} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/node-install/redeem", strings.NewReader(`{"current_token":""}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.RemoteAddr = ip + ":12345"
		rec := httptest.NewRecorder()
		f.s.redeemInstall(rec, req)
		if rec.Code != 200 {
			t.Fatalf("redeem %d failed: %d %s", i, rec.Code, rec.Body.String())
		}
		var out struct {
			NodeID int64 `json:"node_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.NodeID == 0 {
			t.Fatalf("invalid redeem payload: %s", rec.Body.String())
		}
		if i == 0 {
			in1 = out.NodeID
		} else {
			in2 = out.NodeID
		}
	}
	if in1 == in2 {
		t.Fatalf("expected two distinct nodes, got %d", in1)
	}
	t.Cleanup(func() {
		_, _ = f.p.Exec(ctx, "DELETE FROM rule_traffic_minute WHERE node_id=ANY($1)", []int64{in1, in2, exit1, exit2})
		_, _ = f.p.Exec(ctx, "DELETE FROM rule_usage WHERE node_id=ANY($1)", []int64{in1, in2, exit1, exit2})
		_, _ = f.p.Exec(ctx, "DELETE FROM grants WHERE node_id=ANY($1)", []int64{in1, in2, exit1, exit2})
		_, _ = f.p.Exec(ctx, "DELETE FROM node_ip_state WHERE node_id=ANY($1)", []int64{in1, in2, exit1, exit2})
		_, _ = f.p.Exec(ctx, "DELETE FROM rules WHERE ingress_group_id=$1", inGroupID)
		_, _ = f.p.Exec(ctx, "DELETE FROM node_groups WHERE id=ANY($1)", []int64{inGroupID, outGroupID})
		_, _ = f.p.Exec(ctx, "DELETE FROM nodes WHERE id=ANY($1)", []int64{in1, in2, exit1, exit2})
	})

	// Create a multi-ingress x multi-egress TLS SNI rule.
	ruleRes := f.request(f.user, "rules", "POST", map[string]any{
		"ingress_group_id": inGroupID,
		"egress_group_id":  outGroupID,
		"protocol":         "tcp",
		"listen_port":      0,
		"sni_names":        []string{"app.example.com"},
		"targets":          []string{"127.0.0.1:443"},
		"balance":          "round_robin",
		"enabled":          true,
	})
	securityStatus(t, ruleRes, 200)
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(ruleRes.Body.Bytes(), &created); err != nil || created.ID == 0 {
		t.Fatalf("invalid rule response: %s", ruleRes.Body.String())
	}

	stream := &StreamServer{Server: f.s}
	for _, nid := range []int64{in1, in2} {
		if _, err := f.p.Exec(ctx, "UPDATE nodes SET protocol_version=34 WHERE id=$1", nid); err != nil {
			t.Fatal(err)
		}
		msg, err := stream.exchange(ctx, f.p, nid, &pb.AgentMessage{ProtocolVersion: 34, InstanceId: Secret()})
		if err != nil {
			t.Fatalf("exchange ingress %d: %v", nid, err)
		}
		if len(msg.Rules) != 1 || msg.Rules[0].Id != created.ID || msg.Rules[0].TlsInboundId == 0 || len(msg.Rules[0].EgressPeers) != 2 {
			t.Fatalf("ingress %d expected 1 broadcast rule with TLS inbound and 2 egress peers, got %+v", nid, msg.Rules)
		}
	}

	// Egress node should receive EgressRule entries for both ingress nodes.
	exitMsg, err := stream.exchange(ctx, f.p, exit1, &pb.AgentMessage{ProtocolVersion: 34, InstanceId: Secret()})
	if err != nil {
		t.Fatal(err)
	}
	if len(exitMsg.EgressRules) != 2 {
		t.Fatalf("expected 2 egress rules (one per ingress node), got %+v", exitMsg.EgressRules)
	}

	// Verify ReportPublicIp is enabled without Telegram and rule_usage records traffic from both ingress nodes.
	for i, nid := range []int64{in1, in2} {
		var instanceID string
		if err := f.p.QueryRow(ctx, "SELECT instance_id FROM nodes WHERE id=$1", nid).Scan(&instanceID); err != nil {
			t.Fatal(err)
		}
		v4 := fmt.Sprintf("198.51.100.%d", 20+i)
		v6 := fmt.Sprintf("2602:f3f2::%d", 20+i)
		msg, err := stream.exchange(ctx, f.p, nid, &pb.AgentMessage{
			ProtocolVersion: 34,
			InstanceId:      instanceID,
			RuleUsage:       []*pb.RuleUsage{{RuleId: created.ID, Traffic: int64(1000 * (i + 1))}},
			PublicIp:        &pb.PublicIPStatus{CheckedUnix: 1796540000, Ipv4: v4, Ipv6: v6},
		})
		if err != nil {
			t.Fatalf("report usage/ip on ingress %d: %v", nid, err)
		}
		if !msg.Node.ReportPublicIp {
			t.Fatalf("expected ReportPublicIp=true without Telegram for ingress %d", nid)
		}
		var savedV4, savedV6 string
		if err := f.p.QueryRow(ctx, "SELECT ipv4,ipv6 FROM node_ip_state WHERE node_id=$1", nid).Scan(&savedV4, &savedV6); err != nil || savedV4 != v4 || savedV6 != v6 {
			t.Fatalf("expected node_ip_state=(%s,%s) for node %d without Telegram, got (%s,%s) (%v)", v4, v6, nid, savedV4, savedV6, err)
		}
		var recorded int64
		if err := f.p.QueryRow(ctx, "SELECT traffic FROM rule_usage WHERE node_id=$1 AND rule_id=$2", nid, created.ID).Scan(&recorded); err != nil || recorded != int64(1000*(i+1)) {
			t.Fatalf("expected rule_usage=%d for node %d, got %d (%v)", 1000*(i+1), nid, recorded, err)
		}
	}

	// Verify an existing standalone node smoothly joins the ingress group via group install command without duplication.
	existingToken := Secret()
	var existingNodeID int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token,token_hash,enabled,ingress_enabled,allow_direct) VALUES($1,$2,$3,true,false,true) RETURNING id", Secret(), existingToken, Hash(existingToken)).Scan(&existingNodeID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.p.Exec(ctx, "DELETE FROM rule_usage WHERE node_id=$1", existingNodeID)
		_, _ = f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", existingNodeID)
	})
	joinReq := httptest.NewRequest(http.MethodPost, "/api/v1/node-install/redeem", strings.NewReader(fmt.Sprintf(`{"current_token":%q}`, existingToken)))
	joinReq.Header.Set("Authorization", "Bearer "+token)
	joinReq.RemoteAddr = "198.51.100.30:12345"
	joinRec := httptest.NewRecorder()
	f.s.redeemInstall(joinRec, joinReq)
	if joinRec.Code != 200 {
		t.Fatalf("existing node group join failed: %d %s", joinRec.Code, joinRec.Body.String())
	}
	var joinOut struct {
		NodeID int64 `json:"node_id"`
	}
	if err := json.Unmarshal(joinRec.Body.Bytes(), &joinOut); err != nil || joinOut.NodeID != existingNodeID {
		t.Fatalf("expected existing node %d to join group, got %+v", existingNodeID, joinOut)
	}
	var inGroup bool
	if err := f.p.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM node_group_members WHERE group_id=$1 AND node_id=$2)", inGroupID, existingNodeID).Scan(&inGroup); err != nil || !inGroup {
		t.Fatalf("expected existing node %d in group %d", existingNodeID, inGroupID)
	}

	// Verify admin default fallback rule on ingress group sets DefaultRuleId and RejectEmptySni=false on SharedTLSInbound.
	if _, err := f.p.Exec(ctx, "INSERT INTO user_node_groups(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING", f.admin, inGroupID); err != nil {
		t.Fatal(err)
	}
	adminRuleRes := f.request(f.admin, "rules", "POST", map[string]any{
		"ingress_group_id": inGroupID,
		"protocol":         "tcp",
		"listen_port":      0,
		"sni_names":        []string{"fallback.example.com"},
		"targets":          []string{"127.0.0.1:443"},
		"balance":          "round_robin",
		"enabled":          true,
	})
	securityStatus(t, adminRuleRes, 200)
	var adminRule struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(adminRuleRes.Body.Bytes(), &adminRule); err != nil || adminRule.ID == 0 {
		t.Fatalf("invalid admin rule response: %s", adminRuleRes.Body.String())
	}
	saveGroupRes := f.request(f.admin, fmt.Sprintf("admin/node-groups/%d", inGroupID), "PUT", map[string]any{
		"name":                    "ingress-fallback-test",
		"public_address":          "entry.example.com",
		"ingress_tls_port":        8443,
		"group_kind":              "ingress",
		"default_rule_id":         adminRule.ID,
		"tls_inbound_only":        true,
		"allow_empty_sni":         false,
		"allowed_sni":             []string{".example.com"},
		"enabled":                 true,
		"node_ids":                []int64{in1, in2, existingNodeID},
		"strategy":                "least_connections",
		"health_interval_seconds": 5,
		"health_failures":         3,
		"health_successes":        2,
	})
	securityStatus(t, saveGroupRes, 200)
	var in1Instance string
	var in1TLSOnly bool
	if err := f.p.QueryRow(ctx, "SELECT instance_id,tls_inbound_only FROM nodes WHERE id=$1", in1).Scan(&in1Instance, &in1TLSOnly); err != nil {
		t.Fatal(err)
	}
	if !in1TLSOnly {
		t.Fatalf("expected tls_inbound_only=true propagated to ingress member %d", in1)
	}
	fbMsg, err := stream.exchange(ctx, f.p, in1, &pb.AgentMessage{ProtocolVersion: 34, InstanceId: in1Instance})
	if err != nil {
		t.Fatal(err)
	}
	foundStrict := false
	for _, ti := range fbMsg.Node.TlsInbounds {
		if ti.Port == 8443 && ti.DefaultRuleId == adminRule.ID && ti.RejectEmptySni && len(ti.AllowedSni) == 1 && ti.AllowedSni[0] == ".example.com" {
			foundStrict = true
		}
	}
	if !foundStrict {
		t.Fatalf("expected strict anti-scanning SharedTLSInbound (RejectEmptySni=true, AllowedSni=[.example.com]), got %+v", fbMsg.Node.TlsInbounds)
	}

	// Explicit allow_empty_sni=true opens bare-IP fallback, and changing ingress_tls_port cleans up orphaned 8443 listener.
	saveGroupRes2 := f.request(f.admin, fmt.Sprintf("admin/node-groups/%d", inGroupID), "PUT", map[string]any{
		"name":                    "ingress-fallback-test",
		"public_address":          "entry.example.com",
		"ingress_tls_port":        9444,
		"group_kind":              "ingress",
		"default_rule_id":         adminRule.ID,
		"tls_inbound_only":        true,
		"allow_empty_sni":         true,
		"allowed_sni":             []string{".example.com"},
		"enabled":                 true,
		"node_ids":                []int64{in1, in2, existingNodeID},
		"strategy":                "least_connections",
		"health_interval_seconds": 5,
		"health_failures":         3,
		"health_successes":        2,
	})
	securityStatus(t, saveGroupRes2, 200)
	fbMsg2, err := stream.exchange(ctx, f.p, in1, &pb.AgentMessage{ProtocolVersion: 34, InstanceId: in1Instance})
	if err != nil {
		t.Fatal(err)
	}
	foundNewPort := false
	foundOldPort := false
	for _, ti := range fbMsg2.Node.TlsInbounds {
		if ti.Port == 8443 {
			foundOldPort = true
		}
		if ti.Port == 9444 && ti.DefaultRuleId == adminRule.ID && !ti.RejectEmptySni {
			foundNewPort = true
		}
	}
	if foundOldPort || !foundNewPort {
		t.Fatalf("expected orphan port 8443 cleaned up and 9444 active with allow_empty_sni=true, got %+v", fbMsg2.Node.TlsInbounds)
	}

	// Verify OS-rebuild recovery: an offline member re-running group install with empty current_token from same IP reuses existing node_id.
	if _, err := f.p.Exec(ctx, "UPDATE nodes SET last_seen=now()-interval '2 minutes' WHERE id=$1", in2); err != nil {
		t.Fatal(err)
	}
	rebuildReq := httptest.NewRequest(http.MethodPost, "/api/v1/node-install/redeem", strings.NewReader(`{"current_token":""}`))
	rebuildReq.Header.Set("Authorization", "Bearer "+token)
	rebuildReq.RemoteAddr = "198.51.100.11:54321"
	rebuildRec := httptest.NewRecorder()
	f.s.redeemInstall(rebuildRec, rebuildReq)
	if rebuildRec.Code != 200 {
		t.Fatalf("rebuild recovery failed: %d %s", rebuildRec.Code, rebuildRec.Body.String())
	}
	var rebuildOut struct {
		NodeID int64 `json:"node_id"`
	}
	if err := json.Unmarshal(rebuildRec.Body.Bytes(), &rebuildOut); err != nil || rebuildOut.NodeID != in2 {
		t.Fatalf("expected OS-rebuild group install to reuse offline node %d, got %+v", in2, rebuildOut)
	}
}

func TestIngressGroupAutoRuleMigrationAndConflictPrevention(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()

	var n1, n2 int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,public_address,token_hash,enabled,ingress_enabled,allow_direct,protocol_version) VALUES($1,'entry-auto.example.com',$2,true,true,true,34) RETURNING id", "mig-n1-"+Secret()[:6], Hash(Secret())).Scan(&n1); err != nil {
		t.Fatal(err)
	}
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,public_address,token_hash,enabled,ingress_enabled,allow_direct,protocol_version) VALUES($1,'203.0.113.20',$2,true,true,true,34) RETURNING id", "mig-n2-"+Secret()[:6], Hash(Secret())).Scan(&n2); err != nil {
		t.Fatal(err)
	}
	testAuthorize(t, f.p, f.user, n1)
	testAuthorize(t, f.p, f.user, n2)

	var inbound1 int64
	cfgBytes, _ := json.Marshal(map[string]any{
		"name": "443", "port": 443, "enabled": true, "allowed_sni": []string{},
		"proxy_accept": "off", "max_handshakes": 128, "default_rule_id": 0,
		"reject_empty_sni": true, "unknown_sni_action": "reject", "handshake_timeout_seconds": 5,
	})
	if err := f.p.QueryRow(ctx, "INSERT INTO node_tls_inbounds(node_id,config,port) VALUES($1,$2,443) RETURNING id", n1, cfgBytes).Scan(&inbound1); err != nil {
		t.Fatal(err)
	}

	// Create a single-node shared TLS rule on n1 and seed historical usage.
	r1Res := f.request(f.user, "rules", "POST", RuleInput{
		NodeID: n1, TLSInboundID: inbound1, SNINames: []string{"app1.example.com"},
		Protocol: "tcp", Targets: []string{"127.0.0.1:8443"}, Enabled: true,
	})
	securityStatus(t, r1Res, 200)
	var r1 struct{ ID int64 }
	_ = json.Unmarshal(r1Res.Body.Bytes(), &r1)
	if _, err := f.p.Exec(ctx, "UPDATE rule_usage SET traffic=8888 WHERE node_id=$1 AND rule_id=$2", n1, r1.ID); err != nil {
		t.Fatal(err)
	}

	// Create an ingress group with migrate_rules=true and empty domain/port: should infer both and migrate r1 in-place.
	gRes := f.request(f.admin, "admin/node-groups", "POST", map[string]any{
		"name":                    "auto-mig-" + Secret()[:6],
		"group_kind":              "ingress",
		"migrate_rules":           true,
		"grant_all_plans":         false,
		"enabled":                 true,
		"node_ids":                []int64{n1, n2},
		"strategy":                "least_connections",
		"health_interval_seconds": 5,
		"health_failures":         3,
		"health_successes":        2,
	})
	securityStatus(t, gRes, 200)
	var gOut struct {
		ID            int64 `json:"id"`
		MigratedCount int   `json:"migrated_count"`
	}
	if err := json.Unmarshal(gRes.Body.Bytes(), &gOut); err != nil || gOut.ID == 0 || gOut.MigratedCount != 1 {
		t.Fatalf("expected migrated_count=1, got %s", gRes.Body.String())
	}

	var pubAddr, kind string
	var tlsPort int
	if err := f.p.QueryRow(ctx, "SELECT public_address,ingress_tls_port,group_kind FROM node_groups WHERE id=$1", gOut.ID).Scan(&pubAddr, &tlsPort, &kind); err != nil {
		t.Fatal(err)
	}
	if pubAddr != "entry-auto.example.com" || tlsPort != 443 || kind != "ingress" {
		t.Fatalf("expected inferred domain/port/kind, got %q %d %q", pubAddr, tlsPort, kind)
	}

	var ruleNodeID, ruleGroupID, ruleInboundID int64
	if err := f.p.QueryRow(ctx, "SELECT COALESCE(node_id,0),COALESCE(ingress_group_id,0),COALESCE(tls_inbound_id,0) FROM rules WHERE id=$1", r1.ID).Scan(&ruleNodeID, &ruleGroupID, &ruleInboundID); err != nil {
		t.Fatal(err)
	}
	if ruleNodeID != 0 || ruleGroupID != gOut.ID || ruleInboundID != 0 {
		t.Fatalf("rule not migrated in-place: node=%d group=%d inbound=%d", ruleNodeID, ruleGroupID, ruleInboundID)
	}

	var n1Traffic int64
	var n2UsageExists bool
	if err := f.p.QueryRow(ctx, "SELECT traffic FROM rule_usage WHERE node_id=$1 AND rule_id=$2", n1, r1.ID).Scan(&n1Traffic); err != nil || n1Traffic != 8888 {
		t.Fatalf("historical rule_usage lost: %v %d", err, n1Traffic)
	}
	if err := f.p.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rule_usage WHERE node_id=$1 AND rule_id=$2)", n2, r1.ID).Scan(&n2UsageExists); err != nil || !n2UsageExists {
		t.Fatalf("expected rule_usage backfilled for sibling node n2")
	}

	// Updating group without group_kind preserves existing 'ingress' kind.
	putRes := f.request(f.admin, fmt.Sprintf("admin/node-groups/%d", gOut.ID), "PUT", map[string]any{
		"name":                    "auto-mig-updated-" + Secret()[:6],
		"public_address":          "entry-auto.example.com",
		"ingress_tls_port":        443,
		"enabled":                 true,
		"node_ids":                []int64{n1, n2},
		"strategy":                "least_connections",
		"health_interval_seconds": 5,
		"health_failures":         3,
		"health_successes":        2,
	})
	securityStatus(t, putRes, 200)
	if err := f.p.QueryRow(ctx, "SELECT group_kind FROM node_groups WHERE id=$1", gOut.ID).Scan(&kind); err != nil || kind != "ingress" {
		t.Fatalf("expected group_kind preserved as ingress, got %q (%v)", kind, err)
	}

	// Creating a conflicting single-node TLS rule on n1 for the same SNI on port 443 must be blocked.
	conflictRes := f.request(f.user, "rules", "POST", RuleInput{
		NodeID: n1, TLSInboundID: inbound1, SNINames: []string{"app1.example.com"},
		Protocol: "tcp", Targets: []string{"127.0.0.1:9443"}, Enabled: true,
	})
	securityStatus(t, conflictRes, 400)

	// Creating a non-conflicting single-node rule on n2 and invoking one-click migrate-rules succeeds.
	var inbound2 int64
	if err := f.p.QueryRow(ctx, "SELECT id FROM node_tls_inbounds WHERE node_id=$1 AND port=443", n2).Scan(&inbound2); err != nil {
		t.Fatal(err)
	}
	r2Res := f.request(f.user, "rules", "POST", RuleInput{
		NodeID: n2, TLSInboundID: inbound2, SNINames: []string{"app2.example.com"},
		Protocol: "tcp", Targets: []string{"127.0.0.1:8444"}, Enabled: true,
	})
	securityStatus(t, r2Res, 200)
	migRes := f.request(f.admin, fmt.Sprintf("admin/node-groups/%d/migrate-rules", gOut.ID), "POST", map[string]any{})
	securityStatus(t, migRes, 200)
	var migOut struct {
		OK            bool `json:"ok"`
		MigratedCount int  `json:"migrated_count"`
	}
	if err := json.Unmarshal(migRes.Body.Bytes(), &migOut); err != nil || !migOut.OK || migOut.MigratedCount != 1 {
		t.Fatalf("expected one-click migrate-rules migrated_count=1, got %s", migRes.Body.String())
	}
}

func TestIngressGroupDNSHealthProbeAndStandbyFailover(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()

	var lastPayload struct {
		IPv4 []string `json:"ipv4"`
	}
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		_ = json.NewDecoder(r.Body).Decode(&lastPayload)
		w.WriteHeader(200)
	}))
	defer webhook.Close()

	var primaryID, standbyID int64
	k1, k2 := Secret(), Secret()
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,public_address,token_hash,token,enabled,ingress_enabled,last_seen) VALUES($1,'203.0.113.11',$2,$3,true,true,now()) RETURNING id", "pri-"+Secret()[:6], Hash(k1), k1).Scan(&primaryID); err != nil {
		t.Fatal(err)
	}
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,public_address,token_hash,token,enabled,ingress_enabled,last_seen) VALUES($1,'203.0.113.22',$2,$3,true,true,now()) RETURNING id", "stb-"+Secret()[:6], Hash(k2), k2).Scan(&standbyID); err != nil {
		t.Fatal(err)
	}
	defer f.p.Exec(ctx, "DELETE FROM nodes WHERE id=ANY($1)", []int64{primaryID, standbyID})

	dnsCfg, _ := json.Marshal(map[string]any{
		"enabled":         true,
		"provider":        "webhook",
		"record_name":     "ha.example.com",
		"webhook_url":     webhook.URL,
		"ipv4":            true,
		"ipv6":            false,
		"ttl":             60,
		"offline_seconds": 30,
	})
	var groupID int64
	if err := f.p.QueryRow(ctx, "INSERT INTO node_groups(name,group_kind,enabled,dns_config) VALUES($1,'ingress',true,$2) RETURNING id", "ha-"+Secret()[:6], dnsCfg).Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	defer f.p.Exec(ctx, "DELETE FROM node_groups WHERE id=$1", groupID)

	if _, err := f.p.Exec(ctx, "INSERT INTO node_group_members(group_id,node_id,role,weight) VALUES($1,$2,'active',1),($1,$3,'standby',1)", groupID, primaryID, standbyID); err != nil {
		t.Fatal(err)
	}

	// 1. Primary healthy -> only primary IP published, standby stays hidden from public DNS.
	if err := f.s.syncSingleGroupDNS(ctx, groupID); err != nil {
		t.Fatalf("sync primary healthy failed: %v", err)
	}
	if len(lastPayload.IPv4) != 1 || lastPayload.IPv4[0] != "203.0.113.11" {
		t.Fatalf("expected only primary IP 203.0.113.11 in DNS, got %v", lastPayload.IPv4)
	}

	// 2. Primary connectivity probe becomes unreachable -> auto-excluded & standby automatically takes over.
	if _, err := f.p.Exec(ctx, `INSERT INTO node_ip_recovery(node_id,generation,config,status,status_received_at) VALUES($1,1,'{"enabled":true}'::jsonb,'{"state":"unreachable","reachable":false,"failures":3}'::jsonb,now())`, primaryID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncSingleGroupDNS(ctx, groupID); err != nil {
		t.Fatalf("sync standby failover failed: %v", err)
	}
	if len(lastPayload.IPv4) != 1 || lastPayload.IPv4[0] != "203.0.113.22" {
		t.Fatalf("expected standby IP 203.0.113.22 after primary unreachable, got %v", lastPayload.IPv4)
	}
	var stRaw []byte
	if err := f.p.QueryRow(ctx, "SELECT dns_status FROM node_groups WHERE id=$1", groupID).Scan(&stRaw); err != nil {
		t.Fatal(err)
	}
	var st struct {
		StandbyFallback bool `json:"standby_fallback"`
		UnhealthyNodes  int  `json:"unhealthy_nodes"`
	}
	_ = json.Unmarshal(stRaw, &st)
	if !st.StandbyFallback || st.UnhealthyNodes != 1 {
		t.Fatalf("expected standby_fallback=true and unhealthy_nodes=1, got %+v", st)
	}

	// 3. Primary recovers -> automatically switches back to primary IP and hides standby again.
	if _, err := f.p.Exec(ctx, `UPDATE node_ip_recovery SET status='{"state":"healthy","reachable":true,"failures":0}'::jsonb, status_received_at=now() WHERE node_id=$1`, primaryID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncSingleGroupDNS(ctx, groupID); err != nil {
		t.Fatalf("sync primary recovery failed: %v", err)
	}
	if len(lastPayload.IPv4) != 1 || lastPayload.IPv4[0] != "203.0.113.11" {
		t.Fatalf("expected recovery back to primary IP 203.0.113.11, got %v", lastPayload.IPv4)
	}

	// 4. ensureNodeTLSInboundPort re-enables a previously disabled shared inbound on the group's port.
	if _, err := f.p.Exec(ctx, `INSERT INTO node_tls_inbounds(node_id,port,config) VALUES($1,8443,'{"name":"8443","port":8443,"enabled":false}'::jsonb)`, primaryID); err != nil {
		t.Fatal(err)
	}
	tx, err := f.p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureNodeTLSInboundPort(ctx, tx, primaryID, 8443); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var enabledStr string
	if err := f.p.QueryRow(ctx, "SELECT config->>'enabled' FROM node_tls_inbounds WHERE node_id=$1 AND port=8443", primaryID).Scan(&enabledStr); err != nil || enabledStr != "true" {
		t.Fatalf("expected disabled shared TLS inbound to be auto-enabled, got %q (%v)", enabledStr, err)
	}
}
