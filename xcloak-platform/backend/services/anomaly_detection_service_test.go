package services

import (
	"encoding/json"
	"strings"
	"testing"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

func TestAnomalyResponseRequiresExplicitFindingsAndKnownEvidence(t *testing.T) {
	evidence := []anomalyEvidence{{ID: 1, Kind: "user", Observation: "5 local accounts observed in inventory"}}
	for _, invalid := range []string{
		`{}`, `{"findings":null}`, "not JSON",
		`{"findings":[{"evidence_id":88,"severity":"low","description":"fixture"}]}`,
		`{"findings":[{"evidence_id":1,"severity":"unexpected","description":"fixture"}]}`,
		`{"findings":[{"evidence_id":1,"severity":"low","description":"a"},{"evidence_id":1,"severity":"low","description":"b"}]}`,
	} {
		if _, err := parseAnomalyJSON(1, invalid, evidence); err == nil {
			t.Fatalf("accepted invalid provider response %q", invalid)
		}
	}
	findings, err := parseAnomalyJSON(1, `{"findings":[]}`, evidence)
	if err != nil || findings == nil || len(findings) != 0 {
		t.Fatalf("explicit empty assessment returned %#v, %v", findings, err)
	}
	findings, err = parseAnomalyJSON(9, `{"findings":[{"evidence_id":1,"severity":"low","description":"Review the account count"}]}`, evidence)
	if err != nil || len(findings) != 1 || findings[0].AgentID != 9 || findings[0].Source != "ai" || findings[0].FindingType != "user" {
		t.Fatalf("expected one attributed finding, got %#v, %v", findings, err)
	}
	var raw map[string]any
	if err := json.Unmarshal(findings[0].RawContext, &raw); err != nil || raw["indicator"] != evidence[0].Observation {
		t.Fatalf("finding did not record the server's evidence: %#v, %v", raw, err)
	}
}

func TestAnomalyPromptUsesFreshMinimizedEvidence(t *testing.T) {
	receipts := []models.AnomalyInput{
		{Kind: "process", Status: "fresh"}, {Kind: "connection", Status: "fresh", Observed: 2}, {Kind: "user", Status: "stale"},
	}
	evidence := anomalyEvidenceFromInputs([]repositories.AnomalyInputData{
		{Input: receipts[0], Processes: []string{"/home/fixture-person/qa-editor", "qa-editor", "bad\ninstruction"}},
		{Input: receipts[1], Connections: []repositories.AnomalyConnection{
			{Protocol: "tcp", State: "ESTABLISHED", Remote: "10.234.56.78:8443"},
			{Protocol: "tcp", State: "ESTABLISHED", Remote: "10.234.56.79:8443"},
		}},
		{Input: receipts[2]},
	}, receipts)
	prompt := buildAnomalyPrompt(evidence)
	if len(evidence) != 2 || receipts[0].Submitted != 1 || receipts[1].Submitted != 1 || receipts[2].Submitted != 0 ||
		!strings.Contains(prompt, "qa-editor") || !strings.Contains(prompt, "private network, port 8443") ||
		strings.Contains(prompt, "fixture-person") || strings.Contains(prompt, "10.234") || strings.Contains(prompt, "instruction") {
		t.Fatalf("unexpected submitted evidence: %s", prompt)
	}
}
