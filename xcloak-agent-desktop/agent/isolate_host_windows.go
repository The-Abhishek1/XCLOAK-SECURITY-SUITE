//go:build windows

package agent

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"xcloak-agent-desktop/models"
)

// IsolateHost on Windows uses Windows Defender Firewall (netsh advfirewall)
// to block all inbound and outbound traffic except to/from the XCloak
// management server and loopback.
//
// Requires the agent to run as Administrator or LocalSystem.
// A PowerShell rollback script is written to %ProgramData%\XCloak\isolate-rollback.ps1
// with locked ACLs (never %TEMP%).
func IsolateHost(task models.AgentTask) error {
	var payload IsolatePayload
	if len(task.Payload) > 0 {
		if err := json.Unmarshal(task.Payload, &payload); err != nil {
			return fmt.Errorf("invalid isolate_host payload: %w", err)
		}
	}

	// Validate all AllowIPs before changing firewall state.
	validIPs := make([]string, 0, len(payload.AllowIPs))
	for _, rawIP := range payload.AllowIPs {
		ip := strings.TrimSpace(rawIP)
		if ip == "" {
			continue
		}
		validIP, err := validateFirewallAddress(ip)
		if err != nil {
			return fmt.Errorf("invalid allow_ip: %w", err)
		}
		validIPs = append(validIPs, validIP)
	}

	if _, err := exec.LookPath("netsh"); err != nil {
		return fmt.Errorf("netsh not found — is the agent running as Administrator?")
	}

	fmt.Println("[isolate] Applying network isolation (Windows/WDF)...")

	// ── 1. Block all inbound and outbound by default ──────────────
	for _, profile := range []string{"domain", "private", "public"} {
		if out, err := exec.Command("netsh", "advfirewall", "set",
			profile+"profile", "firewallpolicy",
			"blockinbound,blockoutbound",
		).CombinedOutput(); err != nil {
			return fmt.Errorf("netsh set %s policy failed: %s — %s", profile, err, string(out))
		}
	}

	// ── 2. Remove any prior XCloak isolation rules ────────────────
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule",
		"name=XCloak-Isolate-Allow").Run()

	// ── 3. Allow loopback (127.0.0.1 / ::1) ─────────────────────
	for _, dir := range []string{"in", "out"} {
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			"name=XCloak-Isolate-Allow-Loopback",
			"dir="+dir, "action=allow", "enable=yes",
			"protocol=any", "remoteip=127.0.0.1,::1",
		).Run()
	}

	// ── 4. Allow validated management IPs ────────────────────────
	for _, ip := range validIPs {
		for _, dir := range []string{"in", "out"} {
			if out, err := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
				"name=XCloak-Isolate-Allow",
				"dir="+dir, "action=allow", "enable=yes",
				"protocol=any",
				"remoteip="+ip,
			).CombinedOutput(); err != nil {
				fmt.Printf("[isolate] warn: could not allow %s %s: %s — %s\n",
					ip, dir, err, string(out))
			}
		}
	}

	// ── 5. Write PowerShell rollback script in ACL-locked state dir ─
	stateDir, err := ensureAgentStateDir()
	if err != nil {
		return fmt.Errorf("create agent state directory: %w", err)
	}
	if err := lockWindowsDirACL(stateDir); err != nil {
		return fmt.Errorf("lock agent state directory ACL: %w", err)
	}

	rollback := `# XCloak isolation rollback
# Run as Administrator: powershell -ExecutionPolicy Bypass -File isolate-rollback.ps1
netsh advfirewall set allprofiles firewallpolicy allowinbound,allowoutbound
netsh advfirewall firewall delete rule name="XCloak-Isolate-Allow"
netsh advfirewall firewall delete rule name="XCloak-Isolate-Allow-Loopback"
Write-Host "Network isolation lifted"
`
	rollbackPath := filepath.Join(stateDir, "isolate-rollback.ps1")
	if err := writeFileNoFollow(rollbackPath, []byte(rollback), 0600); err != nil {
		return fmt.Errorf("write rollback script: %w", err)
	}
	if err := lockWindowsFileACL(rollbackPath); err != nil {
		return fmt.Errorf("lock rollback script ACL: %w", err)
	}

	fmt.Printf("[isolate] Host isolated. Rollback: powershell -File %s\n", rollbackPath)
	return nil
}
