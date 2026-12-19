//go:build darwin

package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"xcloak-agent-desktop/models"
)

const (
	macOSPFAchorName = "com.xcloak"
	macOSPFAnchorDir = "/etc/pf.anchors"
	macOSPFAnchorFile = "/etc/pf.anchors/com.xcloak"
)

// ApplyFirewallRules writes Xcloak-managed Packet Filter rules into the
// dedicated /etc/pf.anchors/com.xcloak anchor and reloads only that anchor so
// existing macOS system PF rules are preserved.
func ApplyFirewallRules(task models.AgentTask) (string, error) {
	var payload FirewallSyncPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return "", fmt.Errorf("invalid firewall_sync payload: %w", err)
	}

	lines, err := buildMacOSPFRules(payload)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(macOSPFAnchorDir, 0o755); err != nil {
		return "", fmt.Errorf("create pf anchor directory: %w", err)
	}
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(macOSPFAnchorFile, []byte(content), 0o600); err != nil {
		return "", fmt.Errorf("write pf anchor %s: %w", macOSPFAnchorFile, err)
	}

	// Validate syntax before applying.
	if out, err := exec.Command("pfctl", "-nf", macOSPFAnchorFile).CombinedOutput(); err != nil {
		return "", fmt.Errorf("pfctl syntax check failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	// Load rules into dedicated anchor and ensure PF is enabled.
	if out, err := exec.Command("pfctl", "-a", macOSPFAchorName, "-f", macOSPFAnchorFile).CombinedOutput(); err != nil {
		return "", fmt.Errorf("pfctl anchor load failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("pfctl", "-e").Run()

	return fmt.Sprintf("applied %d rule(s) to macOS pf anchor %s", len(payload.Rules), macOSPFAchorName), nil
}
