package repositories

import (
	"os"
	"strings"
	"testing"
)

func TestDashboardSnapshotSQLContracts(t *testing.T) {
	raw, err := os.ReadFile("dashboard_snapshot.go")
	if err != nil {
		t.Fatalf("read dashboard_snapshot.go: %v", err)
	}
	src := string(raw)

	// P1 (#22): Critical findings must exclude patched/closed/mitigated findings
	// and include agentless tenant vulnerabilities via LEFT JOIN.
	for _, want := range []string{
		"FROM vulnerabilities v LEFT JOIN agents a ON a.id = v.agent_id",
		"COALESCE(v.tenant_id, a.tenant_id) = $1",
		"NOT IN ('patched', 'closed', 'mitigated', 'false_positive', 'accepted')",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("dashboard_snapshot.go missing expected critical-findings SQL contract: %q", want)
		}
	}

	// P2 (#23): Trend bucket indexing must guard against out-of-bounds indices.
	if !strings.Contains(src, "if index < 0 || index >= len(result.AlertTrend)") {
		t.Errorf("dashboard_snapshot.go missing bounds guard in readDashboardTrend")
	}

	// P2 (#65): Timestamp bounds must not use bare ::timestamp casts (use ::timestamptz AT TIME ZONE 'UTC').
	if strings.Contains(src, "$2::timestamp ") || strings.Contains(src, "$2::timestamp)") ||
		strings.Contains(src, "$3::timestamp ") || strings.Contains(src, "$3::timestamp)") {
		t.Errorf("dashboard_snapshot.go still contains bare ::timestamp cast instead of ($N::timestamptz AT TIME ZONE 'UTC')")
	}
}
