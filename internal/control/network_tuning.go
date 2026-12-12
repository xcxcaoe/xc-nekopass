package control

import (
	_ "embed"
	"net/http"
	"strings"
)

//go:embed assets/tune-network.sh
var embeddedNetworkTuneScript string

const networkTuneScriptVersion = "1.0.0"

func (s *Server) networkTuneBaseURL(r *http.Request) string {
	v, err := s.readSettings(r.Context())
	if err == nil {
		if base := strings.TrimRight(strings.TrimSpace(v.PanelURL), "/"); base != "" {
			return base
		}
	}
	scheme := "http"
	if s.requestHTTPS(r) {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

func buildNetworkTuneCommand(scriptURL string, mode string, dryRun bool, restartAgent bool, rollback bool) string {
	args := []string{}
	if rollback {
		args = append(args, "--rollback")
	} else {
		if mode != "" {
			args = append(args, "--mode="+mode)
		}
		if dryRun {
			args = append(args, "--dry-run")
		}
		if restartAgent {
			args = append(args, "--restart-agent")
		}
	}
	argStr := ""
	if len(args) > 0 {
		argStr = " -s -- " + strings.Join(args, " ")
	}
	q := shellQuote(scriptURL)
	return "curl -fsSL " + q + " | sudo bash" + argStr
}

func (s *Server) networkTuneScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="nekopass-tune-network.sh"`)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	normalized := strings.ReplaceAll(embeddedNetworkTuneScript, "\r\n", "\n")
	_, _ = w.Write([]byte(normalized))
}

func (s *Server) adminNetworkTuning(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	base := s.networkTuneBaseURL(r)
	scriptURL := base + "/tune-network.sh"
	writeJSON(w, http.StatusOK, map[string]any{
		"version":    networkTuneScriptVersion,
		"script_url": scriptURL,
		"commands": map[string]string{
			"auto":     buildNetworkTuneCommand(scriptURL, "auto", false, false, false),
			"tcp":      buildNetworkTuneCommand(scriptURL, "tcp", false, false, false),
			"udp":      buildNetworkTuneCommand(scriptURL, "udp", false, false, false),
			"dry_run":  buildNetworkTuneCommand(scriptURL, "auto", true, false, false),
			"rollback": buildNetworkTuneCommand(scriptURL, "", false, false, true),
		},
	})
}
