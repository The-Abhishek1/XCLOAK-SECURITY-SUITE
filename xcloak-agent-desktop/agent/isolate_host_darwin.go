//go:build darwin

package agent

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"

	"xcloak-agent-desktop/models"
)

const (
	macOSIsolateAnchor     = "com.xcloak.isolate"
	macOSIsolateAnchorFile = "/etc/pf.anchors/com.xcloak.isolate"
)

// IsolateHost isolates a macOS endpoint using a dedicated PF anchor while
// preserving loopback and the allow-listed Xcloak management server IPs.
func IsolateHost(task models.AgentTask) error {
	var payload IsolatePayload
	if len(task.Payload) > 0 {
		if err := json.Unmarshal(task.Payload, &payload); err != nil {
			return fmt.Errorf("invalid isolate_host payload: %w", err)
		}
	}

	lines, err := buildMacOSIsolatePFRules(payload.AllowIPs)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(macOSPFAnchorDir, 0o755); err != nil {
		return fmt.Errorf("create pf anchor directory: %w", err)
	}
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(macOSIsolateAnchorFile, []byte(content), 0o600); err != nil {
		return fmt.Errorf("write pf isolation anchor: %w", err)
	}
	if out, err := exec.Command("pfctl", "-nf", macOSIsolateAnchorFile).CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl isolation syntax check failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("pfctl", "-a", macOSIsolateAnchor, "-f", macOSIsolateAnchorFile).CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl isolation load failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("pfctl", "-e").Run()

	if payload.Duration > 0 {
		go func(d time.Duration) {
			time.Sleep(d)
			if err := exec.Command("pfctl", "-a", macOSIsolateAnchor, "-F", "all").Run(); err != nil {
				slog.Error("macos isolation rollback failed", "error", err)
				return
			}
			slog.Info("macos host isolation rolled back after duration", "seconds", payload.Duration)
		}(time.Duration(payload.Duration) * time.Second)
	}
	return nil
}
