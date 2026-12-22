//go:build linux

package agent

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"xcloak-agent-desktop/models"
)

// IsolateHost applies iptables rules to block all traffic except to/from
// the XCloak management server (so the agent stays in contact).
//
// On Linux this uses iptables; on systems without it the function returns an
// error rather than silently succeeding. A rollback script is written inside
// the 0700 root-owned agent state directory (/var/lib/xcloak/isolate-rollback.sh)
// so an admin can un-isolate manually without touching world-writable /tmp.
func IsolateHost(task models.AgentTask) error {
	var payload IsolatePayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return fmt.Errorf("invalid isolate_host payload: %w", err)
	}

	// Validate all AllowIPs before changing any firewall rules.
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

	// Verify iptables is available.
	if _, err := exec.LookPath("iptables"); err != nil {
		return fmt.Errorf("iptables not found — isolation not supported on this host")
	}

	fmt.Println("Applying network isolation...")

	// Flush existing INPUT/OUTPUT rules and set default DROP.
	cmds := [][]string{
		{"iptables", "-F", "INPUT"},
		{"iptables", "-F", "OUTPUT"},
		{"iptables", "-F", "FORWARD"},
		{"iptables", "-P", "INPUT", "DROP"},
		{"iptables", "-P", "OUTPUT", "DROP"},
		{"iptables", "-P", "FORWARD", "DROP"},

		// Allow loopback.
		{"iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"},
		{"iptables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"},

		// Allow established/related connections.
		{"iptables", "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		{"iptables", "-A", "OUTPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
	}

	// Allow traffic to/from each validated IP in the allow list (management IPs).
	for _, ip := range validIPs {
		cmds = append(cmds,
			[]string{"iptables", "-A", "INPUT", "-s", ip, "-j", "ACCEPT"},
			[]string{"iptables", "-A", "OUTPUT", "-d", ip, "-j", "ACCEPT"},
		)
	}

	for _, cmd := range cmds {
		if out, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput(); err != nil {
			// If a rule fails, abort without completing isolation.
			return fmt.Errorf("iptables error: %s — %s", err, string(out))
		}
	}

	rollbackPath, err := writeLinuxIsolateRollbackScript()
	if err != nil {
		return fmt.Errorf("host isolated but failed to write rollback script: %w", err)
	}

	fmt.Printf("Host isolated. Rollback: %s\n", rollbackPath)
	return nil
}

func writeLinuxIsolateRollbackScript() (string, error) {
	stateDir, err := ensureAgentStateDir()
	if err != nil {
		return "", err
	}
	rollbackPath := filepath.Join(stateDir, "isolate-rollback.sh")
	rollback := "#!/bin/bash\nset -euo pipefail\niptables -F\niptables -P INPUT ACCEPT\niptables -P OUTPUT ACCEPT\niptables -P FORWARD ACCEPT\necho 'Network isolation lifted'\n"
	if err := writeFileNoFollow(rollbackPath, []byte(rollback), 0700); err != nil {
		return "", err
	}
	return rollbackPath, nil
}
