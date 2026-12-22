package agent

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// SyncRule mirrors the wire format from the backend (enterprise fields included).
type SyncRule struct {
	ID            int      `json:"id"`
	Name          string   `json:"name"`
	SourceIP      string   `json:"source_ip"`
	DestinationIP string   `json:"destination_ip"`
	Protocol      string   `json:"protocol"`
	Port          int      `json:"port"`
	PortRange     string   `json:"port_range"`  // "80", "8000-9000", "80,443"
	Direction     string   `json:"direction"`   // "in" | "out" | "both"
	LogEnabled    bool     `json:"log_enabled"`
	LogPrefix     string   `json:"log_prefix"`
	Action        string   `json:"action"`
	Priority      int      `json:"priority"`
	Tags          []string `json:"tags"`
}

// FirewallSyncPayload is the task payload dispatched from the backend.
type FirewallSyncPayload struct {
	Rules         []SyncRule `json:"rules"`
	Mode          string     `json:"mode"`           // "replace" | "append"
	AllowManage   string     `json:"allow_manage"`   // always-whitelist this IP
	DefaultAction string     `json:"default_action"` // "allow" | "deny"
	SyncID        int64      `json:"sync_id"`
}

const maxLogPrefixBytes = 29

// validateFirewallAddress validates an IPv4/IPv6 address or CIDR block.
// Rejects whitespace, control characters, shell metacharacters, and flags.
func validateFirewallAddress(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty IP/CIDR address")
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return "", fmt.Errorf("invalid IP/CIDR address %q: contains whitespace or control characters", raw)
	}
	if ip := net.ParseIP(raw); ip != nil {
		return raw, nil
	}
	if _, _, err := net.ParseCIDR(raw); err == nil {
		return raw, nil
	}
	return "", fmt.Errorf("invalid IP/CIDR address %q", raw)
}

// validateFirewallProtocol allowlists supported protocols.
func validateFirewallProtocol(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("invalid protocol %q", raw)
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "any", "all":
		return "any", nil
	case "tcp", "udp", "icmp":
		return strings.ToLower(strings.TrimSpace(raw)), nil
	default:
		return "", fmt.Errorf("unsupported protocol %q (allowed: tcp, udp, icmp, any)", raw)
	}
}

// validateFirewallAction allowlists firewall rule actions.
func validateFirewallAction(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("invalid action %q", raw)
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "allow", "accept", "pass":
		return "allow", nil
	case "deny", "drop":
		return "drop", nil
	case "reject":
		return "reject", nil
	case "log":
		return "log", nil
	default:
		return "", fmt.Errorf("unsupported action %q", raw)
	}
}

// validateFirewallDirection allowlists firewall rule directions.
func validateFirewallDirection(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("invalid direction %q", raw)
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "both":
		return "both", nil
	case "in", "inbound":
		return "in", nil
	case "out", "outbound":
		return "out", nil
	default:
		return "", fmt.Errorf("unsupported direction %q", raw)
	}
}

// validateDefaultAction allowlists payload default actions.
func validateDefaultAction(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("invalid default_action %q", raw)
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "allow":
		return "allow", nil
	case "deny":
		return "deny", nil
	default:
		return "", fmt.Errorf("unsupported default_action %q", raw)
	}
}

// validatePortSpec validates a port or comma-separated list of ports/ranges
// (e.g. "80", "8000-9000", "80,443,8000-8080") with 1 <= port <= 65535 and
// start <= end.
func validatePortSpec(spec string) (string, error) {
	if spec == "" {
		return "", nil
	}
	if strings.ContainsAny(spec, " \t\r\n\x00") {
		return "", fmt.Errorf("invalid port specification %q: contains whitespace or control characters", spec)
	}
	parts := strings.Split(spec, ",")
	if len(parts) > 15 {
		return "", fmt.Errorf("invalid port specification %q: too many port entries (max 15)", spec)
	}
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return "", fmt.Errorf("invalid port specification %q: empty entry", spec)
		}
		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return "", fmt.Errorf("invalid port range %q", part)
			}
			start, err := parseStrictPort(bounds[0])
			if err != nil {
				return "", fmt.Errorf("invalid port range start in %q: %w", part, err)
			}
			end, err := parseStrictPort(bounds[1])
			if err != nil {
				return "", fmt.Errorf("invalid port range end in %q: %w", part, err)
			}
			if start > end {
				return "", fmt.Errorf("invalid port range %q: start > end", part)
			}
			normalized = append(normalized, fmt.Sprintf("%d-%d", start, end))
		} else {
			p, err := parseStrictPort(part)
			if err != nil {
				return "", fmt.Errorf("invalid port %q: %w", part, err)
			}
			normalized = append(normalized, strconv.Itoa(p))
		}
	}
	return strings.Join(normalized, ","), nil
}

func parseStrictPort(s string) (int, error) {
	if s == "" || len(s) > 5 {
		return 0, fmt.Errorf("port %q out of range", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("port %q must be numeric", s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("port %q must be between 1 and 65535", s)
	}
	return v, nil
}

// sanitizeLogPrefix strips newlines, quotes, whitespace, backslashes, and
// control characters, capping the result to 29 bytes (iptables limit).
func sanitizeLogPrefix(prefix string) string {
	var b strings.Builder
	for _, r := range prefix {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == ':' || r == '_' || r == '-' || r == '.' || r == '/' {
			if b.Len() >= maxLogPrefixBytes {
				break
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// effectivePortSpec returns the iptables/netsh port specification for a rule.
// Prefers PortRange if set, falls back to Port.
func effectivePortSpec(r SyncRule) string {
	if r.PortRange != "" {
		return r.PortRange
	}
	if r.Port > 0 {
		return fmt.Sprintf("%d", r.Port)
	}
	return ""
}

// validatedPortSpec validates r.Port and r.PortRange and returns the normalized port spec.
func validatedPortSpec(r SyncRule) (string, error) {
	if r.Port < 0 || r.Port > 65535 {
		return "", fmt.Errorf("port %d out of range (1..65535)", r.Port)
	}
	spec := effectivePortSpec(r)
	if spec == "" {
		return "", nil
	}
	return validatePortSpec(spec)
}

func describeRule(r SyncRule) string {
	src := r.SourceIP
	if src == "" {
		src = "any"
	}
	dst := r.DestinationIP
	if dst == "" {
		dst = "any"
	}
	portSpec := effectivePortSpec(r)
	portStr := ""
	if portSpec != "" {
		portStr = ":" + portSpec
	}
	dir := r.Direction
	if dir == "" {
		dir = "both"
	}
	return fmt.Sprintf("[%s] %s→%s%s %s %s", dir, src, dst, portStr, r.Protocol, r.Action)
}

func sanitizeComment(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 32 && r < 127 && r != '"' && r != '\'' && r != '\\' {
			return r
		}
		return '_'
	}, s)
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}
