package control

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/tlsinbound"
)

func TestUDPIngressCreationPolicy(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	var restricted, open, exit int64
	for _, id := range []*int64{&restricted, &open, &exit} {
		key := Secret()
		if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,token) VALUES($1,$2,$3) RETURNING id", Secret(), Hash(key), key).Scan(id); err != nil {
			t.Fatal(err)
		}
		testAuthorize(t, f.p, f.user, *id)
	}
	defer func() {
		f.p.Exec(ctx, "DELETE FROM rules WHERE user_id=$1", f.user)
		f.p.Exec(ctx, "DELETE FROM nodes WHERE id=ANY($1)", []int64{restricted, open, exit})
	}()
	makeRule := func(node int64, protocol string, port int) RuleInput {
		return RuleInput{NodeID: node, Protocol: protocol, ListenPort: port, Targets: []string{"8.8.8.8:53"}, Enabled: true}
	}
	create := func(in RuleInput) int64 {
		t.Helper()
		w := f.request(f.user, "rules", "POST", in)
		securityStatus(t, w, 200)
		var out struct{ ID int64 }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.ID == 0 {
			t.Fatal("missing created rule ID", err)
		}
		return out.ID
	}
	udp := makeRule(restricted, "udp", 24001)
	udpID := create(udp) // The default permits UDP; this rule is grandfathered.
	tcp := makeRule(restricted, "tcp", 24002)
	tcpID := create(tcp)
	remoteUDP := makeRule(open, "udp", 24003)
	remoteID := create(remoteUDP)
	setPolicy := func(node int64, value bool) {
		t.Helper()
		v, _, err := loadNodeInput(ctx, f.p, node)
		if err != nil {
			t.Fatal(err)
		}
		v.DenyUDPIngressCreation = &value
		securityStatus(t, f.request(f.admin, fmt.Sprintf("admin/nodes/%d", node), "PUT", v), 200)
	}
	setPolicy(restricted, true)
	assertBlocked := func(path, method string, body any) {
		t.Helper()
		w := f.request(f.user, path, method, body)
		securityStatus(t, w, 400)
		if !strings.Contains(w.Body.String(), "此节点禁止创建新的 UDP 入站规则") {
			t.Fatalf("unexpected rejection: %s", w.Body.String())
		}
	}
	assertBlocked("rules", "POST", makeRule(restricted, "udp", 24004))
	converted := tcp
	converted.Protocol = "udp"
	assertBlocked(fmt.Sprintf("rules/%d", tcpID), "PUT", converted)
	moved := remoteUDP
	moved.NodeID = restricted
	assertBlocked(fmt.Sprintf("rules/%d", remoteID), "PUT", moved)
	for _, action := range []string{"edit", "switch"} {
		assertBlocked("rules/batch", "POST", map[string]any{"ids": []int64{tcpID, remoteID}, "action": action, "node_id": restricted, "patch": map[string]any{"node_id": restricted}})
		var actual int64
		if err := f.p.QueryRow(ctx, "SELECT node_id FROM rules WHERE id=$1", remoteID).Scan(&actual); err != nil || actual != open {
			t.Fatal("failed batch moved a UDP rule", err)
		}
	}
	var before, after int
	f.p.QueryRow(ctx, "SELECT count(*) FROM rules WHERE user_id=$1", f.user).Scan(&before)
	for _, entries := range [][]RuleInput{
		{makeRule(restricted, "tcp", 24005), makeRule(restricted, "udp", 24006)},
		{makeRule(restricted, "tcp_udp", 24007)},
	} {
		assertBlocked("rules/import", "POST", map[string]any{"rules": entries})
		if err := f.p.QueryRow(ctx, "SELECT count(*) FROM rules WHERE user_id=$1", f.user).Scan(&after); err != nil || after != before {
			t.Fatal("failed import committed partial rules", err)
		}
	}
	// Copying is also a new admission, even when the original rule is allowed.
	copy := udp
	copy.ListenPort = 24008
	assertBlocked("rules", "POST", copy)
	create(makeRule(restricted, "tcp", 24009))
	udp.Name = "edited existing UDP"
	udp.Targets = []string{"1.1.1.1:53"}
	securityStatus(t, f.request(f.user, fmt.Sprintf("rules/%d", udpID), "PUT", udp), 200)
	securityStatus(t, f.request(f.user, "rules/batch", "POST", map[string]any{"ids": []int64{udpID}, "action": "edit", "patch": map[string]any{"node_id": restricted, "balance": "round_robin"}}), 200)
	for _, action := range []string{"disable", "enable"} {
		securityStatus(t, f.request(f.user, "rules/batch", "POST", map[string]any{"ids": []int64{udpID}, "action": action}), 200)
	}
	// Restricting ingress must not prohibit using the same node as an exit.
	if _, err := f.p.Exec(ctx, "UPDATE nodes SET tunnel_exit_enabled=true,tunnel_protocol='plain_udp',tunnel_listen_port=25000,tunnel_public_host='exit.example.test',deny_udp_ingress_creation=true WHERE id=$1", exit); err != nil {
		t.Fatal(err)
	}
	if _, err := f.p.Exec(ctx, "INSERT INTO node_tunnel_links(ingress_node_id,egress_node_id,token) VALUES($1,$2,$3)", open, exit, Secret()); err != nil {
		t.Fatal(err)
	}
	viaExit := makeRule(open, "udp", 24010)
	viaExit.EgressNodeID = exit
	create(viaExit)
	// Moving away is allowed. Once it leaves, it cannot move back.
	udp.NodeID = open
	securityStatus(t, f.request(f.user, fmt.Sprintf("rules/%d", udpID), "PUT", udp), 200)
	udp.NodeID = restricted
	assertBlocked(fmt.Sprintf("rules/%d", udpID), "PUT", udp)
	// Admins managing a user's rules use the same policy, without bypassing it.
	securityStatus(t, f.request(f.admin, fmt.Sprintf("admin/users/%d/rules", f.user), "POST", copy), 400)
	securityStatus(t, f.request(f.other, fmt.Sprintf("rules/%d", udpID), "PUT", udp), 400)
	setPolicy(restricted, false)
	create(makeRule(restricted, "udp", 24011))
}

func TestUDPIngressPolicySettingsPersistenceAndPermissions(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	var id int64
	key := Secret()
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,token) VALUES($1,$2,$3) RETURNING id", Secret(), Hash(key), key).Scan(&id); err != nil {
		t.Fatal(err)
	}
	defer f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", id)
	testAuthorize(t, f.p, f.user, id)
	base := fmt.Sprintf("admin/nodes/%d", id)
	value, _, err := loadNodeInput(ctx, f.p, id)
	if err != nil || value.DenyUDPIngressCreation == nil || *value.DenyUDPIngressCreation {
		t.Fatal("UDP ingress should be permitted by default", err)
	}
	deny := true
	value.DenyUDPIngressCreation = &deny
	securityStatus(t, f.request(f.user, base, "PUT", value), 403)
	securityStatus(t, f.request(f.admin, base, "PUT", value), 200)
	for _, endpoint := range []string{"admin/nodes", "rule-nodes"} {
		w := f.request(map[bool]int64{true: f.admin, false: f.user}[endpoint == "admin/nodes"], endpoint, "GET", nil)
		securityStatus(t, w, 200)
		var nodes []struct {
			ID   int64
			Deny bool `json:"deny_udp_ingress_creation"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &nodes); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, node := range nodes {
			if node.ID == id {
				found = node.Deny
			}
		}
		if !found {
			t.Fatal("node policy was not exposed to its authorized UI", endpoint)
		}
	}
	// Older full/partial clients must not erase a policy field they don't send.
	data, _ := json.Marshal(value)
	var basic NodeBasicInput
	var protocols NodeProtocolsInput
	json.Unmarshal(data, &basic)
	json.Unmarshal(data, &protocols)
	value.DenyUDPIngressCreation = nil
	protocols.DenyUDPIngressCreation = nil
	for _, request := range []struct {
		path string
		body any
	}{{base, value}, {base + "/basic", basic}, {base + "/protocols", protocols}} {
		securityStatus(t, f.request(f.admin, request.path, "PUT", request.body), 200)
		loaded, _, err := loadNodeInput(ctx, f.p, id)
		if err != nil || loaded.DenyUDPIngressCreation == nil || !*loaded.DenyUDPIngressCreation {
			t.Fatal("omitting policy erased restriction", request.path, err)
		}
	}
	deny = false
	protocols.DenyUDPIngressCreation = &deny
	securityStatus(t, f.request(f.user, base+"/protocols", "PUT", protocols), 403)
	securityStatus(t, f.request(f.admin, base+"/protocols", "PUT", protocols), 200)
	loaded, _, err := loadNodeInput(ctx, f.p, id)
	if err != nil || loaded.DenyUDPIngressCreation == nil || *loaded.DenyUDPIngressCreation {
		t.Fatal("explicitly clearing restriction failed", err)
	}
}

func TestUDPIngressToggleHotReloadsStreamConfig(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	var nodeID int64
	key := Secret()
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,token,protocol_version) VALUES($1,$2,$3,$4) RETURNING id", "udp-hot-"+Secret()[:6], Hash(key), key, pb.QUICInboundVersion).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	defer func() {
		f.p.Exec(ctx, "DELETE FROM rules WHERE user_id=$1", f.user)
		f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", nodeID)
	}()
	testAuthorize(t, f.p, f.user, nodeID)

	cfg := tlsinbound.DefaultConfig()
	cfg.Name = "shared-quic"
	cfg.Port = 24530
	w := f.request(f.admin, fmt.Sprintf("admin/nodes/%d/tls-inbounds", nodeID), "PUT", map[string]any{"config": cfg})
	securityStatus(t, w, 200)
	var inbound struct{ ID int64 }
	_ = json.Unmarshal(w.Body.Bytes(), &inbound)

	create := func(in RuleInput) int64 {
		t.Helper()
		res := f.request(f.user, "rules", "POST", in)
		securityStatus(t, res, 200)
		var out struct{ ID int64 }
		_ = json.Unmarshal(res.Body.Bytes(), &out)
		return out.ID
	}
	plainUDP := create(RuleInput{NodeID: nodeID, Protocol: "udp", ListenPort: 24531, Targets: []string{"127.0.0.1:5353"}, Enabled: true})
	quicUDP := create(RuleInput{NodeID: nodeID, Protocol: "udp", TLSInboundID: inbound.ID, SNINames: []string{"updates.cdn-apple.com"}, Targets: []string{"127.0.0.1:20501"}, Enabled: true})
	tcpRule := create(RuleInput{NodeID: nodeID, Protocol: "tcp", TLSInboundID: inbound.ID, SNINames: []string{"updates.cdn-apple.com"}, Targets: []string{"127.0.0.1:8443"}, Enabled: true})

	stream := &StreamServer{Server: f.s}
	instanceID := "instance-" + Secret()[:16]
	checkStates := func(wantUDP, wantTCP bool) {
		t.Helper()
		msg, err := stream.exchange(ctx, f.p, nodeID, &pb.AgentMessage{ProtocolVersion: pb.QUICInboundVersion, InstanceId: instanceID})
		if err != nil {
			t.Fatal(err)
		}
		got := map[int64]bool{}
		for _, r := range msg.Rules {
			got[r.Id] = r.Enabled
		}
		if got[plainUDP] != wantUDP || got[quicUDP] != wantUDP || got[tcpRule] != wantTCP {
			t.Fatalf("unexpected enabled map: plainUDP=%v quicUDP=%v tcp=%v (want udp=%v tcp=%v)", got[plainUDP], got[quicUDP], got[tcpRule], wantUDP, wantTCP)
		}
	}

	// Default allowed: both UDP rules and TCP rule are enabled.
	checkStates(true, true)

	// Uncheck UDP ingress forwarding: both UDP rules immediately turn off while TCP remains enabled.
	v, _, err := loadNodeInput(ctx, f.p, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	deny := true
	v.DenyUDPIngressCreation = &deny
	securityStatus(t, f.request(f.admin, fmt.Sprintf("admin/nodes/%d", nodeID), "PUT", v), 200)
	checkStates(false, true)

	// Re-check UDP ingress forwarding: both UDP rules immediately turn back on.
	deny = false
	v.DenyUDPIngressCreation = &deny
	securityStatus(t, f.request(f.admin, fmt.Sprintf("admin/nodes/%d", nodeID), "PUT", v), 200)
	checkStates(true, true)

	// Switch to udp_only via ingress_protocol_mode: TCP immediately turns off while UDP stays active.
	udpOnly := "udp_only"
	v.IngressProtocolMode = &udpOnly
	securityStatus(t, f.request(f.admin, fmt.Sprintf("admin/nodes/%d", nodeID), "PUT", v), 200)
	checkStates(true, false)

	// New TCP admission is rejected while node is in udp_only mode.
	wReject := f.request(f.user, "rules", "POST", RuleInput{NodeID: nodeID, Protocol: "tcp", ListenPort: 24532, Targets: []string{"127.0.0.1:443"}, Enabled: true})
	securityStatus(t, wReject, 400)
	if !strings.Contains(wReject.Body.String(), "禁止创建新的 TCP 入站规则") {
		t.Fatalf("expected TCP admission rejection in udp_only mode, got: %s", wReject.Body.String())
	}

	// Switch back to both: both UDP and TCP rules turn back on immediately.
	both := "both"
	v.IngressProtocolMode = &both
	securityStatus(t, f.request(f.admin, fmt.Sprintf("admin/nodes/%d", nodeID), "PUT", v), 200)
	checkStates(true, true)
}

func TestIngressGroupProtocolModeSyncAndInheritance(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	var nodeID int64
	key := Secret()
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,token,protocol_version) VALUES($1,$2,$3,$4) RETURNING id", "grp-mode-"+Secret()[:6], Hash(key), key, pb.QUICInboundVersion).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	defer func() {
		f.p.Exec(ctx, "DELETE FROM rules WHERE user_id=$1", f.user)
		f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", nodeID)
	}()

	// Create an ingress group in udp_only mode with the node attached.
	createGroup := f.request(f.admin, "admin/node-groups", "POST", map[string]any{
		"name":                    "UDP-ONLY-" + Secret()[:6],
		"group_kind":              "ingress",
		"public_address":          "udp-only.example.test",
		"ingress_tls_port":        24540,
		"ingress_quic_hop_ports":  "24541-24545",
		"ingress_protocol_mode":   "udp_only",
		"enabled":                 true,
		"grant_all_plans":         true,
		"node_ids":                []int64{nodeID},
		"strategy":                "least_connections",
		"health_interval_seconds": 5,
		"health_failures":         3,
		"health_successes":        2,
	})
	securityStatus(t, createGroup, 200)
	var grp struct{ ID int64 }
	_ = json.Unmarshal(createGroup.Body.Bytes(), &grp)
	defer f.p.Exec(ctx, "DELETE FROM node_groups WHERE id=$1", grp.ID)

	// Member node must have automatically inherited udp_only flags.
	var denyTCP, denyUDP bool
	if err := f.p.QueryRow(ctx, "SELECT deny_tcp_ingress,deny_udp_ingress_creation FROM nodes WHERE id=$1", nodeID).Scan(&denyTCP, &denyUDP); err != nil {
		t.Fatal(err)
	}
	if !denyTCP || denyUDP {
		t.Fatalf("expected member node to inherit udp_only (denyTCP=true, denyUDP=false), got denyTCP=%v denyUDP=%v", denyTCP, denyUDP)
	}

	// Group rejects new TCP rule while allowing UDP rule.
	wTCP := f.request(f.user, "rules", "POST", RuleInput{
		IngressGroupID: grp.ID,
		Protocol:       "tcp",
		SNINames:       []string{"a.example.test"},
		Targets:        []string{"127.0.0.1:443"},
		Enabled:        true,
	})
	securityStatus(t, wTCP, 400)
	if !strings.Contains(wTCP.Body.String(), "仅转发 UDP") {
		t.Fatalf("expected udp_only group to reject TCP rule, got: %s", wTCP.Body.String())
	}

	wUDP := f.request(f.user, "rules", "POST", RuleInput{
		IngressGroupID: grp.ID,
		Protocol:       "udp",
		SNINames:       []string{"updates.cdn-apple.com"},
		Targets:        []string{"127.0.0.1:20501"},
		Enabled:        true,
	})
	securityStatus(t, wUDP, 200)

	// Switching the group to tcp_only syncs member node immediately and flips stream rule status.
	updateGroup := f.request(f.admin, fmt.Sprintf("admin/node-groups/%d", grp.ID), "PUT", map[string]any{
		"name":                    "TCP-ONLY-" + Secret()[:6],
		"group_kind":              "ingress",
		"public_address":          "udp-only.example.test",
		"ingress_tls_port":        24540,
		"ingress_quic_hop_ports":  "",
		"ingress_protocol_mode":   "tcp_only",
		"enabled":                 true,
		"node_ids":                []int64{nodeID},
		"strategy":                "least_connections",
		"health_interval_seconds": 5,
		"health_failures":         3,
		"health_successes":        2,
	})
	securityStatus(t, updateGroup, 200)
	if err := f.p.QueryRow(ctx, "SELECT deny_tcp_ingress,deny_udp_ingress_creation FROM nodes WHERE id=$1", nodeID).Scan(&denyTCP, &denyUDP); err != nil {
		t.Fatal(err)
	}
	if denyTCP || !denyUDP {
		t.Fatalf("expected member node to sync tcp_only (denyTCP=false, denyUDP=true), got denyTCP=%v denyUDP=%v", denyTCP, denyUDP)
	}
}
