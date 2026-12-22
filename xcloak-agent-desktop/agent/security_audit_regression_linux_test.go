//go:build linux

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xcloak-agent-desktop/models"
)

// ── CRIT-05: Linux iptables-restore injection rejection & default-deny order ─

func TestLinuxFirewallInjectionRejectionAndDefaultDenyOrder(t *testing.T) {
	// 1. Default-deny ordering: AllowManage and all payload.Rules MUST precede -A XCLOAK -j DROP.
	validPayload := FirewallSyncPayload{
		Mode:          "replace",
		AllowManage:   "10.0.0.5",
		DefaultAction: "deny",
		SyncID:        42,
		Rules: []SyncRule{
			{
				ID:            1,
				Name:          "Allow HTTPS",
				SourceIP:      "192.168.1.0/24",
				DestinationIP: "10.0.0.10",
				Protocol:      "tcp",
				PortRange:     "80,443,8000-8080",
				Direction:     "in",
				Action:        "allow",
				LogEnabled:    true,
				LogPrefix:     "bad\nCOMMIT\n\"' prefix with spaces and super long tail 1234567890",
			},
		},
	}

	script, applied, _, err := buildAtomicLinuxScript(validPayload)
	if err != nil {
		t.Fatalf("expected valid payload to succeed, got: %v", err)
	}
	if applied != 1 {
		t.Fatalf("expected applied=1, got %d", applied)
	}

	idxManage := strings.Index(script, "-A XCLOAK -s 10.0.0.5 -j ACCEPT")
	idxRule := strings.Index(script, "-s 192.168.1.0/24 -d 10.0.0.10 -p tcp -m multiport --dports 80,443,8000:8080")
	idxDrop := strings.Index(script, "-A XCLOAK -j DROP")
	idxCommit := strings.Index(script, "COMMIT\n")

	if idxManage < 0 || idxRule < 0 || idxDrop < 0 || idxCommit < 0 {
		t.Fatalf("missing expected directives in script:\n%s", script)
	}
	if !(idxManage < idxRule && idxRule < idxDrop && idxDrop < idxCommit) {
		t.Fatalf("default-deny rule must appear AFTER AllowManage and all Rules, BEFORE COMMIT:\n%s", script)
	}

	// Verify LogPrefix was sanitized (no injected directive line, capped <= 29 bytes, quoted).
	if strings.Count(script, "\nCOMMIT\n") != 1 {
		t.Fatalf("injected COMMIT directive line leaked into script:\n%s", script)
	}
	sanitizedPrefix := sanitizeLogPrefix(validPayload.Rules[0].LogPrefix)
	if len(sanitizedPrefix) > maxLogPrefixBytes {
		t.Fatalf("sanitized LogPrefix exceeded 29 bytes: %d (%q)", len(sanitizedPrefix), sanitizedPrefix)
	}
	if strings.ContainsAny(sanitizedPrefix, "\r\n\"' ") {
		t.Fatalf("sanitized LogPrefix still contains unsafe chars: %q", sanitizedPrefix)
	}

	// 2. Injection payloads MUST be rejected cleanly.
	injectionCases := []struct {
		name    string
		payload FirewallSyncPayload
	}{
		{
			name: "newline directive injection in AllowManage",
			payload: FirewallSyncPayload{
				AllowManage: "10.0.0.1\n*nat\nCOMMIT",
				Rules:       []SyncRule{{ID: 1, Protocol: "tcp", Port: 22, Action: "allow"}},
			},
		},
		{
			name: "flag injection in SourceIP",
			payload: FirewallSyncPayload{
				Rules: []SyncRule{{ID: 1, SourceIP: "10.0.0.1 -j ACCEPT", Protocol: "tcp", Port: 22, Action: "drop"}},
			},
		},
		{
			name: "newline injection in DestinationIP",
			payload: FirewallSyncPayload{
				Rules: []SyncRule{{ID: 1, DestinationIP: "10.0.0.2\n-F INPUT", Protocol: "tcp", Port: 80, Action: "drop"}},
			},
		},
		{
			name: "protocol flag injection",
			payload: FirewallSyncPayload{
				Rules: []SyncRule{{ID: 1, Protocol: "tcp -j ACCEPT", Port: 80, Action: "drop"}},
			},
		},
		{
			name: "port range flag injection",
			payload: FirewallSyncPayload{
				Rules: []SyncRule{{ID: 1, Protocol: "tcp", PortRange: "80 -j ACCEPT", Action: "drop"}},
			},
		},
		{
			name: "inverted port range start > end",
			payload: FirewallSyncPayload{
				Rules: []SyncRule{{ID: 1, Protocol: "tcp", PortRange: "9000-8000", Action: "drop"}},
			},
		},
		{
			name: "out of range port",
			payload: FirewallSyncPayload{
				Rules: []SyncRule{{ID: 1, Protocol: "tcp", Port: 70000, Action: "drop"}},
			},
		},
		{
			name: "invalid action injection",
			payload: FirewallSyncPayload{
				Rules: []SyncRule{{ID: 1, Protocol: "tcp", Port: 80, Action: "ACCEPT\nCOMMIT"}},
			},
		},
	}

	for _, tc := range injectionCases {
		t.Run(tc.name, func(t *testing.T) {
			if script, _, _, err := buildAtomicLinuxScript(tc.payload); err == nil {
				t.Fatalf("expected injection case %q to be rejected, but got script:\n%s", tc.name, script)
			}
		})
	}
}

func TestIsolateHostRollbackScriptSafeDir(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	prevResolver := resolveAgentStateDir
	resolveAgentStateDir = func() (string, error) { return stateDir, nil }
	defer func() { resolveAgentStateDir = prevResolver }()

	path, err := writeLinuxIsolateRollbackScript()
	if err != nil {
		t.Fatalf("writeLinuxIsolateRollbackScript failed: %v", err)
	}
	if strings.HasPrefix(path, "/tmp/xcloak-isolate-rollback.sh") {
		t.Fatalf("rollback script must not use predictable /tmp path: %s", path)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0700 {
		t.Fatalf("expected rollback script mode 0700, got err=%v mode=%o", err, st.Mode().Perm())
	}

	// Reject injected AllowIPs in IsolateHost before touching iptables.
	badIsoPayload, _ := json.Marshal(IsolatePayload{AllowIPs: []string{"10.0.0.1; id"}})
	if err := IsolateHost(models.AgentTask{Payload: badIsoPayload}); err == nil {
		t.Fatal("expected IsolateHost to reject invalid allow_ip")
	}
}
