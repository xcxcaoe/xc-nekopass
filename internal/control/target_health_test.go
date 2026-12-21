package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

func TestRuleTargetHealthReportAggregationAndInstantCheck(t *testing.T) {
	p := testDB(t)
	ctx := context.Background()
	s := New(p)
	h := s.Handler(http.NotFoundHandler())
	stream := &StreamServer{Server: s}

	owner, _ := testUser(t, p, 1<<30, 5, false)
	other, _ := testUser(t, p, 1<<30, 5, false)
	var nodeID int64
	instance := Secret()[:24]
	if err := p.QueryRow(ctx, `
		INSERT INTO nodes(name, token_hash, port_min, port_max, protocol_version, last_seen, applied_revision)
		VALUES($1, $2, 20000, 59999, $3, now(), 999999) RETURNING id`,
		"probe-node-"+Secret()[:6], Secret(), pb.CurrentVersion).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	testAuthorize(t, p, owner, nodeID)

	ownerToken := Secret()
	otherToken := Secret()
	if _, err := p.Exec(ctx, "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour'),($3,$4,now()+interval '1 hour')",
		Hash(ownerToken), owner, Hash(otherToken), other); err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, q := range []string{
			"DELETE FROM sessions WHERE user_id=$1",
			"DELETE FROM rules WHERE user_id=$1",
			"DELETE FROM rule_usage WHERE user_id=$1",
			"DELETE FROM grants WHERE user_id=$1",
			"DELETE FROM users WHERE id=$1",
		} {
			_, _ = p.Exec(ctx, q, owner)
			_, _ = p.Exec(ctx, q, other)
		}
		_, _ = p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", nodeID)
	}()

	reqAs := func(tok, path, method string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "/api/v1/"+path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "nekopass_session_http", Value: tok})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 1. Create a two-target TCP rule
	w := reqAs(ownerToken, "rules", "POST", RuleInput{
		NodeID:  nodeID,
		Name:    "health-rule",
		Targets: []string{"1.1.1.1:443", "8.8.8.8:443"},
		Balance: "least_traffic",
		Enabled: true,
	})
	if w.Code != 200 {
		t.Fatalf("create rule: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)

	// Ensure applied_revision >= rule's config_revision
	_, _ = p.Exec(ctx, "UPDATE nodes SET applied_revision=9999999, last_seen=now() WHERE id=$1", nodeID)

	// 2. Report both targets failed -> status must become target_unreachable
	nowUnix := time.Now().Unix()
	if _, err := stream.exchange(ctx, p, nodeID, &pb.AgentMessage{
		InstanceId:      instance,
		ProtocolVersion: pb.CurrentVersion,
		AppliedRevision: 9999999,
		RuleTargetHealth: []*pb.RuleTargetHealth{{
			RuleId: created.ID,
			Targets: []*pb.TargetHealth{
				{Target: "1.1.1.1:443", Status: "error", ErrorCode: "port_refused", ErrorMessage: "端口拒绝连接", CheckedUnix: nowUnix},
				{Target: "8.8.8.8:443", Status: "error", ErrorCode: "timeout", ErrorMessage: "连接超时", CheckedUnix: nowUnix},
			},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	getRule := func() map[string]any {
		rw := reqAs(ownerToken, "rules", "GET", nil)
		if rw.Code != 200 {
			t.Fatalf("list rules: %d %s", rw.Code, rw.Body.String())
		}
		var rows []map[string]any
		_ = json.Unmarshal(rw.Body.Bytes(), &rows)
		for _, row := range rows {
			if int64(row["id"].(float64)) == created.ID {
				return row
			}
		}
		t.Fatal("created rule not found")
		return nil
	}

	row := getRule()
	if row["status"] != "target_unreachable" || row["target_health_summary"] != "unreachable" {
		t.Fatalf("expected target_unreachable, got status=%v summary=%v", row["status"], row["target_health_summary"])
	}

	// Verify telegramHome reports abnormal rule count
	homeText, err := s.telegramHome(ctx, SystemSettings{SiteName: "TestPanel"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(homeText, "条目标异常") {
		t.Fatalf("expected telegramHome to report abnormal target count, got: %s", homeText)
	}

	// 3. One target recovers -> status becomes target_degraded
	if _, err := stream.exchange(ctx, p, nodeID, &pb.AgentMessage{
		InstanceId:      instance,
		ProtocolVersion: pb.CurrentVersion,
		AppliedRevision: 9999999,
		RuleTargetHealth: []*pb.RuleTargetHealth{{
			RuleId: created.ID,
			Targets: []*pb.TargetHealth{
				{Target: "1.1.1.1:443", Status: "ok", ErrorCode: "ok", LatencyMs: 24, CheckedUnix: nowUnix + 1},
				{Target: "8.8.8.8:443", Status: "error", ErrorCode: "timeout", ErrorMessage: "连接超时", CheckedUnix: nowUnix + 1},
			},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	row = getRule()
	if row["status"] != "target_degraded" || row["target_health_summary"] != "degraded" {
		t.Fatalf("expected target_degraded, got status=%v summary=%v", row["status"], row["target_health_summary"])
	}

	// 4. Unauthorized user cannot check another user's rule
	unauthW := reqAs(otherToken, "rules/check-targets", "POST", map[string]any{"rule_id": created.ID})
	if unauthW.Code != 403 {
		t.Fatalf("expected 403 for cross-user check, got %d %s", unauthW.Code, unauthW.Body.String())
	}

	// 5. Instant check via POST /api/v1/rules/check-targets coordinated over StreamServer
	doneHTTP := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		doneHTTP <- reqAs(ownerToken, "rules/check-targets", "POST", map[string]any{
			"rule_id": created.ID,
		})
	}()

	var dispatched *pb.TargetCheckRequest
	for i := 0; i < 40; i++ {
		out, err := stream.exchange(ctx, p, nodeID, &pb.AgentMessage{
			InstanceId:      instance,
			ProtocolVersion: pb.CurrentVersion,
			AppliedRevision: 9999999,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(out.TargetChecks) > 0 {
			dispatched = out.TargetChecks[0]
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if dispatched == nil || dispatched.RuleId != created.ID || len(dispatched.Targets) != 2 {
		t.Fatalf("expected dispatched check request, got %+v", dispatched)
	}

	if _, err := stream.exchange(ctx, p, nodeID, &pb.AgentMessage{
		InstanceId:      instance,
		ProtocolVersion: pb.CurrentVersion,
		AppliedRevision: 9999999,
		TargetCheckResults: []*pb.TargetCheckResponse{{
			RequestId: dispatched.RequestId,
			RuleId:    dispatched.RuleId,
			Targets: []*pb.TargetHealth{
				{Target: "1.1.1.1:443", Status: "ok", ErrorCode: "ok", LatencyMs: 12, CheckedUnix: time.Now().Unix()},
				{Target: "8.8.8.8:443", Status: "ok", ErrorCode: "ok", LatencyMs: 19, CheckedUnix: time.Now().Unix()},
			},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	checkResp := <-doneHTTP
	if checkResp.Code != 200 {
		t.Fatalf("check-targets failed: %d %s", checkResp.Code, checkResp.Body.String())
	}
	var parsed map[string]any
	_ = json.Unmarshal(checkResp.Body.Bytes(), &parsed)
	if parsed["probe_status"] != "ok" || parsed["summary"] != "ok" {
		t.Fatalf("unexpected check-targets response: %+v", parsed)
	}

	// Both targets now ok -> rule status is active again!
	row = getRule()
	if row["status"] != "active" || row["target_health_summary"] != "ok" {
		t.Fatalf("expected active after recovery, got status=%v summary=%v", row["status"], row["target_health_summary"])
	}
}
