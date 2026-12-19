//go:build darwin

package agent

// StartFirewallStatsCollector is a no-op on macOS; PF rule telemetry is
// managed via the com.xcloak anchor without iptables packet counters.
func StartFirewallStatsCollector() {}
