package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNetworkTuneScriptEndpointAndAdminAPI(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()

	// 1. Public shell script download endpoint (GET & HEAD)
	handler := f.s.Handler(http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodGet, "/tune-network.sh", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /tune-network.sh, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.HasPrefix(body, "#!/usr/bin/env bash\n") {
		t.Fatalf("script must start with LF bash shebang, got prefix: %q", body[:min(32, len(body))])
	}
	if strings.Contains(body, "\r\n") {
		t.Fatal("script must not contain CRLF line endings")
	}
	for _, needle := range []string{
		"--mode=auto|tcp|udp",
		"--dry-run",
		"--rollback",
		"--restart-agent",
		"net.ipv4.tcp_congestion_control",
		"net.ipv4.tcp_slow_start_after_idle",
		"net.ipv4.tcp_mtu_probing",
		"net.ipv4.tcp_notsent_lowat",
		"net.core.netdev_budget",
		"nf_conntrack_udp_timeout_stream",
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("expected network tuning script to contain %q", needle)
		}
	}

	headReq := httptest.NewRequest(http.MethodHead, "/tune-network.sh", nil)
	headRec := httptest.NewRecorder()
	handler.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("expected 200 empty body for HEAD /tune-network.sh, got %d len=%d", headRec.Code, headRec.Body.Len())
	}

	// 2. Regular user cannot access admin network-tuning metadata API
	userRes := f.request(f.user, "admin/network-tuning", http.MethodGet, nil)
	securityStatus(t, userRes, http.StatusForbidden)

	// 3. Configure panel_url and verify admin API returns panel-derived script URL and commands
	if _, err := f.p.Exec(ctx, `UPDATE site_settings SET config = config || '{"panel_url":"https://panel.example.test"}'::jsonb WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	adminRes := f.request(f.admin, "admin/network-tuning", http.MethodGet, nil)
	securityStatus(t, adminRes, http.StatusOK)
	adminBody := adminRes.Body.String()
	for _, want := range []string{
		"https://panel.example.test/tune-network.sh",
		"--mode=auto",
		"--mode=tcp",
		"--mode=udp",
		"--dry-run",
		"--rollback",
	} {
		if !strings.Contains(adminBody, want) {
			t.Fatalf("expected admin response to contain %q, got %s", want, adminBody)
		}
	}
}
