//go:build !windows

package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"xcloak-agent-desktop/models"
)

// ApplyFirewallRules on Linux translates XCloak rules into iptables rules
// inside a dedicated XCLOAK chain. Uses iptables-restore for atomic apply so
// the ruleset is never partially applied during a replace sync.
func ApplyFirewallRules(task models.AgentTask) (string, error) {
	if _, err := exec.LookPath("iptables"); err != nil {
		return "", fmt.Errorf("iptables not found on this host")
	}

	var payload FirewallSyncPayload
	if err := json.Unmarshal(task.Payload, &payload); err != nil {
		return "", fmt.Errorf("invalid payload: %w", err)
	}

	if len(payload.Rules) == 0 {
		return "no rules in payload — nothing applied", nil
	}

	// Try atomic iptables-restore path; fall back to incremental if not available.
	if _, err := exec.LookPath("iptables-restore"); err == nil {
		return applyAtomicLinux(payload)
	}
	return applyIncrementalLinux(payload)
}

// ─────────────────────────────────────────────────────────────────────────────
// Atomic path: build a full iptables-restore script and pipe it in one shot.
// ─────────────────────────────────────────────────────────────────────────────

func buildAtomicLinuxScript(payload FirewallSyncPayload) (string, int, []string, error) {
	defaultAction, err := validateDefaultAction(payload.DefaultAction)
	if err != nil {
		return "", 0, nil, err
	}

	var allowManage string
	if payload.AllowManage != "" {
		allowManage, err = validateFirewallAddress(payload.AllowManage)
		if err != nil {
			return "", 0, nil, fmt.Errorf("invalid allow_manage: %w", err)
		}
	}

	var buf bytes.Buffer
	var logLines []string
	var applied int

	buf.WriteString("*filter\n")

	// In replace mode we flush the XCLOAK chain; in append mode we leave it.
	if payload.Mode == "replace" {
		buf.WriteString(":XCLOAK - [0:0]\n")
		buf.WriteString("-F XCLOAK\n")
		logLines = append(logLines, fmt.Sprintf("[replace] flushed XCLOAK chain (sync_id=%d)", payload.SyncID))
	} else {
		buf.WriteString(":XCLOAK - [0:0]\n")
		logLines = append(logLines, fmt.Sprintf("[append] adding to XCLOAK chain (sync_id=%d)", payload.SyncID))
	}

	// Management IP whitelist MUST precede user rules and default-deny.
	if allowManage != "" {
		buf.WriteString(fmt.Sprintf("-A XCLOAK -s %s -j ACCEPT\n", allowManage))
		buf.WriteString(fmt.Sprintf("-A XCLOAK -d %s -j ACCEPT\n", allowManage))
		logLines = append(logLines, fmt.Sprintf("whitelist manage IP %s", allowManage))
	}

	for _, rule := range payload.Rules {
		argSlices, ruleErr := ruleToIPTablesArgs(rule)
		if ruleErr != nil {
			return "", 0, nil, fmt.Errorf("rule %d (%s): %w", rule.ID, sanitizeComment(rule.Name), ruleErr)
		}
		for _, args := range argSlices {
			line, fmtErr := formatIPTablesRestoreLine(args)
			if fmtErr != nil {
				return "", 0, nil, fmt.Errorf("rule %d (%s): %w", rule.ID, sanitizeComment(rule.Name), fmtErr)
			}
			buf.WriteString(line + "\n")
		}
		logLines = append(logLines, fmt.Sprintf("OK  rule %d (%s) → %s", rule.ID, rule.Name, describeRule(rule)))
		applied++
	}

	// Default policy tail rule MUST come AFTER AllowManage and all payload.Rules.
	if defaultAction == "deny" {
		buf.WriteString("-A XCLOAK -j DROP\n")
	}

	buf.WriteString("COMMIT\n")

	return buf.String(), applied, logLines, nil
}

func applyAtomicLinux(payload FirewallSyncPayload) (string, error) {
	script, applied, logLines, err := buildAtomicLinuxScript(payload)
	if err != nil {
		return "", err
	}

	// Ensure the chain exists and is hooked before restore.
	exec.Command("iptables", "-N", "XCLOAK").Run()
	hookChain("INPUT")
	hookChain("OUTPUT")
	hookChain("FORWARD")

	cmd := exec.Command("iptables-restore", "--noflush")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("iptables-restore failed: %s — %s", err, strings.TrimSpace(string(out)))
	}

	return fmt.Sprintf("applied=%d skipped=0 sync_id=%d (atomic)\n%s",
		applied, payload.SyncID, strings.Join(logLines, "\n")), nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Incremental fallback (iptables-restore not available)
// ─────────────────────────────────────────────────────────────────────────────

func applyIncrementalLinux(payload FirewallSyncPayload) (string, error) {
	defaultAction, err := validateDefaultAction(payload.DefaultAction)
	if err != nil {
		return "", err
	}

	var allowManage string
	if payload.AllowManage != "" {
		allowManage, err = validateFirewallAddress(payload.AllowManage)
		if err != nil {
			return "", fmt.Errorf("invalid allow_manage: %w", err)
		}
	}

	// Validate every rule up front before touching the live chain.
	type preparedRule struct {
		rule      SyncRule
		argSlices [][]string
	}
	prepared := make([]preparedRule, 0, len(payload.Rules))
	for _, rule := range payload.Rules {
		argSlices, ruleErr := ruleToIPTablesArgs(rule)
		if ruleErr != nil {
			return "", fmt.Errorf("rule %d (%s): %w", rule.ID, sanitizeComment(rule.Name), ruleErr)
		}
		prepared = append(prepared, preparedRule{rule: rule, argSlices: argSlices})
	}

	var applied, skipped int
	var logLines []string

	exec.Command("iptables", "-N", "XCLOAK").Run()
	hookChain("INPUT")
	hookChain("OUTPUT")
	hookChain("FORWARD")

	if payload.Mode == "replace" {
		exec.Command("iptables", "-F", "XCLOAK").Run()
		logLines = append(logLines, fmt.Sprintf("[replace] flushed XCLOAK chain (sync_id=%d)", payload.SyncID))
	} else {
		logLines = append(logLines, fmt.Sprintf("[append] adding to XCLOAK chain (sync_id=%d)", payload.SyncID))
	}

	if allowManage != "" {
		runIPT("-A", "XCLOAK", "-s", allowManage, "-j", "ACCEPT")
		runIPT("-A", "XCLOAK", "-d", allowManage, "-j", "ACCEPT")
		logLines = append(logLines, fmt.Sprintf("whitelist manage IP %s", allowManage))
	}

	for _, pr := range prepared {
		var ruleFailed bool
		for _, args := range pr.argSlices {
			if len(args) < 2 {
				continue
			}
			// Pass validated []string args directly — never join & split with strings.Fields.
			out, execErr := exec.Command("iptables", args...).CombinedOutput()
			if execErr != nil {
				logLines = append(logLines, fmt.Sprintf("ERR rule %d (%s): %s %s", pr.rule.ID, pr.rule.Name, execErr, string(out)))
				ruleFailed = true
				break
			}
		}
		if ruleFailed {
			skipped++
		} else {
			logLines = append(logLines, fmt.Sprintf("OK  rule %d (%s) → %s", pr.rule.ID, pr.rule.Name, describeRule(pr.rule)))
			applied++
		}
	}

	if defaultAction == "deny" {
		runIPT("-A", "XCLOAK", "-j", "DROP")
	}

	return fmt.Sprintf("applied=%d skipped=%d sync_id=%d\n%s",
		applied, skipped, payload.SyncID, strings.Join(logLines, "\n")), nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Rule translation
// ─────────────────────────────────────────────────────────────────────────────

// ruleToIPTablesArgs returns one or two validated iptables argument slices
// (without the "iptables" binary prefix) for a SyncRule.
func ruleToIPTablesArgs(r SyncRule) ([][]string, error) {
	action, err := validateFirewallAction(r.Action)
	if err != nil {
		return nil, err
	}
	if _, err := validateFirewallDirection(r.Direction); err != nil {
		return nil, err
	}
	target := actionToTarget(action)

	common, err := buildCommonArgs(r)
	if err != nil {
		return nil, err
	}

	if r.LogEnabled && action != "log" {
		logPrefix := sanitizeLogPrefix(r.LogPrefix)
		if logPrefix == "" {
			logPrefix = sanitizeLogPrefix(fmt.Sprintf("xcloak:%d:", r.ID))
		}
		logArgs := append([]string{"-A", "XCLOAK"}, common...)
		logArgs = append(logArgs, "-j", "LOG", "--log-prefix", logPrefix, "--log-level", "4")
		termArgs := append([]string{"-A", "XCLOAK"}, common...)
		termArgs = append(termArgs, "-j", target)
		return [][]string{logArgs, termArgs}, nil
	}

	args := append([]string{"-A", "XCLOAK"}, common...)
	args = append(args, "-j", target)
	return [][]string{args}, nil
}

func buildCommonArgs(r SyncRule) ([]string, error) {
	var args []string

	if r.SourceIP != "" && !isWildcardIP(r.SourceIP) {
		src, err := validateFirewallAddress(r.SourceIP)
		if err != nil {
			return nil, fmt.Errorf("source_ip: %w", err)
		}
		args = append(args, "-s", src)
	}
	if r.DestinationIP != "" && !isWildcardIP(r.DestinationIP) {
		dst, err := validateFirewallAddress(r.DestinationIP)
		if err != nil {
			return nil, fmt.Errorf("destination_ip: %w", err)
		}
		args = append(args, "-d", dst)
	}

	proto, err := validateFirewallProtocol(r.Protocol)
	if err != nil {
		return nil, err
	}

	portSpec, err := validatedPortSpec(r)
	if err != nil {
		return nil, err
	}

	if proto != "any" {
		args = append(args, "-p", proto)

		if portSpec != "" && (proto == "tcp" || proto == "udp") {
			if strings.ContainsAny(portSpec, ",-") {
				// Multi-port or range — use -m multiport.
				// iptables multiport uses commas for lists and ":" for ranges.
				multiSpec := strings.ReplaceAll(portSpec, "-", ":")
				args = append(args, "-m", "multiport", "--dports", multiSpec)
			} else {
				args = append(args, "--dport", portSpec)
			}
		}
	}

	if r.Name != "" {
		args = append(args, "-m", "comment", "--comment",
			fmt.Sprintf("xcloak:%d:%s", r.ID, sanitizeComment(r.Name)))
	}

	return args, nil
}

// formatIPTablesRestoreLine converts a validated argv slice into a single
// iptables-restore rule line, quoting free-text flag values safely and
// rejecting any control characters or newlines.
func formatIPTablesRestoreLine(args []string) (string, error) {
	tokens := make([]string, 0, len(args))
	for i, arg := range args {
		if strings.ContainsAny(arg, "\r\n\x00") {
			return "", fmt.Errorf("disallowed control character in iptables argument")
		}
		needsQuote := i > 0 && (args[i-1] == "--log-prefix" || args[i-1] == "--comment")
		if needsQuote {
			if strings.ContainsAny(arg, "\"\\") {
				return "", fmt.Errorf("disallowed quote/escape in iptables argument")
			}
			tokens = append(tokens, `"`+arg+`"`)
		} else {
			if strings.ContainsAny(arg, " \t\"'\\") {
				return "", fmt.Errorf("unexpected whitespace or quote in iptables argument %q", arg)
			}
			tokens = append(tokens, arg)
		}
	}
	return strings.Join(tokens, " "), nil
}

func actionToTarget(action string) string {
	switch strings.ToLower(action) {
	case "deny", "drop":
		return "DROP"
	case "reject":
		return "REJECT"
	case "log":
		return "LOG"
	default:
		return "ACCEPT"
	}
}

func isWildcardIP(ip string) bool {
	return ip == "" || ip == "any" || ip == "0.0.0.0/0" || ip == "::/0"
}

func hookChain(parent string) {
	out, _ := exec.Command("iptables", "-L", parent, "-n").Output()
	if strings.Contains(string(out), "XCLOAK") {
		return
	}
	exec.Command("iptables", "-I", parent, "1", "-j", "XCLOAK").Run()
}

func runIPT(args ...string) {
	exec.Command("iptables", args...).Run()
}
