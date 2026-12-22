//go:build windows

package agent

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"xcloak-agent-desktop/models"
)

// ApplyFirewallRules on Windows translates XCloak rules into Windows Defender
// Firewall rules using `netsh advfirewall firewall`.
// Rules are namespaced with "XCloak-<id>-<name>" for clean replace-mode flush.
// Requires elevated privileges (Administrator or LocalSystem).
func ApplyFirewallRules(task models.AgentTask) (string, error) {
	if _, err := exec.LookPath("netsh"); err != nil {
		return "", fmt.Errorf("netsh not found — is this running as Administrator?")
	}

	var payload FirewallSyncPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return "", fmt.Errorf("invalid payload: %w", err)
	}

	if len(payload.Rules) == 0 {
		return "no rules in payload — nothing applied", nil
	}

	if _, err := validateDefaultAction(payload.DefaultAction); err != nil {
		return "", err
	}

	var allowManage string
	if payload.AllowManage != "" {
		var err error
		allowManage, err = validateFirewallAddress(payload.AllowManage)
		if err != nil {
			return "", fmt.Errorf("invalid allow_manage: %w", err)
		}
	}

	// Validate all rules up front before modifying Windows Firewall state.
	for _, rule := range payload.Rules {
		if err := validateWDFRule(rule); err != nil {
			return "", fmt.Errorf("rule %d (%s): %w", rule.ID, sanitizeRuleName(rule.Name), err)
		}
	}

	var applied, skipped int
	var log []string

	if payload.Mode == "replace" {
		deleteXCloakRules()
		log = append(log, fmt.Sprintf("[replace] flushed XCloak rules (sync_id=%d)", payload.SyncID))
	}

	if allowManage != "" {
		addAllowRule(
			fmt.Sprintf("XCloak-manage-in-%s", sanitizeRuleName(allowManage)),
			"in", allowManage, "", "", "",
		)
		addAllowRule(
			fmt.Sprintf("XCloak-manage-out-%s", sanitizeRuleName(allowManage)),
			"out", "", allowManage, "", "",
		)
		log = append(log, fmt.Sprintf("allowed manage IP %s (in+out)", allowManage))
	}

	for _, rule := range payload.Rules {
		errs := applyWDFRule(rule)
		if errs != nil {
			log = append(log, fmt.Sprintf("ERR rule %d (%s): %v", rule.ID, rule.Name, errs))
			skipped++
			continue
		}
		log = append(log, fmt.Sprintf("OK  rule %d (%s) → %s", rule.ID, rule.Name, describeRule(rule)))
		applied++
	}

	return fmt.Sprintf("applied=%d skipped=%d sync_id=%d\n%s",
		applied, skipped, payload.SyncID, strings.Join(log, "\n")), nil
}

func validateWDFRule(r SyncRule) error {
	if _, err := validateFirewallAction(r.Action); err != nil {
		return err
	}
	if _, err := validateFirewallDirection(r.Direction); err != nil {
		return err
	}
	if _, err := validateFirewallProtocol(r.Protocol); err != nil {
		return err
	}
	if _, err := validatedPortSpec(r); err != nil {
		return err
	}
	if r.SourceIP != "" && !isWildcardWin(r.SourceIP) {
		if _, err := validateFirewallAddress(r.SourceIP); err != nil {
			return fmt.Errorf("source_ip: %w", err)
		}
	}
	if r.DestinationIP != "" && !isWildcardWin(r.DestinationIP) {
		if _, err := validateFirewallAddress(r.DestinationIP); err != nil {
			return fmt.Errorf("destination_ip: %w", err)
		}
	}
	return nil
}

// applyWDFRule creates one or two netsh rules for a SyncRule based on direction.
func applyWDFRule(r SyncRule) error {
	normAction, err := validateFirewallAction(r.Action)
	if err != nil {
		return err
	}
	action := "allow"
	if normAction == "drop" || normAction == "reject" {
		action = "block"
	}

	ruleName := fmt.Sprintf("XCloak-%d-%s", r.ID, sanitizeRuleName(r.Name))

	proto, err := validateFirewallProtocol(r.Protocol)
	if err != nil {
		return err
	}

	portStr, err := validatedPortSpec(r)
	if err != nil {
		return err
	}

	dir, err := validateFirewallDirection(r.Direction)
	if err != nil {
		return err
	}

	base := []string{
		"advfirewall", "firewall", "add", "rule",
		"protocol=" + proto,
		"action=" + action,
		"enable=yes",
		"profile=any",
	}

	if (proto == "tcp" || proto == "udp") && portStr != "" {
		base = append(base, "localport="+portStr)
	}

	if dir == "in" || dir == "both" {
		inName := ruleName
		if dir == "both" {
			inName = ruleName + "-in"
		}
		inArgs := append([]string{}, base...)
		inArgs = append(inArgs, "name="+inName, "dir=in")
		if r.SourceIP != "" && !isWildcardWin(r.SourceIP) {
			inArgs = append(inArgs, "remoteip="+r.SourceIP)
		}
		if r.DestinationIP != "" && !isWildcardWin(r.DestinationIP) {
			inArgs = append(inArgs, "localip="+r.DestinationIP)
		}
		if out, err := exec.Command("netsh", inArgs...).CombinedOutput(); err != nil {
			return fmt.Errorf("netsh in: %s — %s", err, strings.TrimSpace(string(out)))
		}
	}

	if dir == "out" || dir == "both" {
		outName := ruleName
		if dir == "both" {
			outName = ruleName + "-out"
		}
		outArgs := append([]string{}, base...)
		outArgs = append(outArgs, "name="+outName, "dir=out")
		if r.DestinationIP != "" && !isWildcardWin(r.DestinationIP) {
			outArgs = append(outArgs, "remoteip="+r.DestinationIP)
		}
		if r.SourceIP != "" && !isWildcardWin(r.SourceIP) {
			outArgs = append(outArgs, "localip="+r.SourceIP)
		}
		if out, err := exec.Command("netsh", outArgs...).CombinedOutput(); err != nil {
			return fmt.Errorf("netsh out: %s — %s", err, strings.TrimSpace(string(out)))
		}
	}

	return nil
}

func isWildcardWin(ip string) bool {
	return ip == "" || ip == "any" || ip == "0.0.0.0/0" || ip == "::/0"
}

// addAllowRule creates a single named allow rule for the management IP.
func addAllowRule(name, dir, remoteIP, localIP, proto, port string) {
	args := []string{
		"advfirewall", "firewall", "add", "rule",
		"name=" + name,
		"dir=" + dir,
		"action=allow",
		"enable=yes",
		"profile=any",
	}
	if proto == "" {
		proto = "any"
	}
	args = append(args, "protocol="+proto)
	if remoteIP != "" {
		args = append(args, "remoteip="+remoteIP)
	}
	if localIP != "" {
		args = append(args, "localip="+localIP)
	}
	if port != "" {
		args = append(args, "localport="+port)
	}
	exec.Command("netsh", args...).Run()
}

// deleteXCloakRules removes all Windows Defender Firewall rules whose display
// name starts with "XCloak-". Uses PowerShell Remove-NetFirewallRule (which
// supports wildcard prefixes natively), with a netsh enumeration fallback.
func deleteXCloakRules() {
	psCmd := exec.Command(
		"powershell", "-NoProfile", "-NonInteractive",
		"-Command", "Remove-NetFirewallRule -DisplayName 'XCloak-*' -ErrorAction SilentlyContinue",
	)
	if err := psCmd.Run(); err == nil {
		return
	}

	// Fallback: enumerate all rules via netsh and delete exact matches by prefix.
	out, err := exec.Command("netsh", "advfirewall", "firewall", "show", "rule", "name=all").Output()
	if err != nil {
		return
	}
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "Rule Name:") {
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(line, "Rule Name:"))
		if !strings.HasPrefix(name, "XCloak-") {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name).Run()
	}
}

// sanitizeRuleName removes characters invalid in netsh rule names.
func sanitizeRuleName(s string) string {
	s = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, s)
	if len(s) > 50 {
		s = s[:50]
	}
	return s
}
