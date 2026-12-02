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
}
