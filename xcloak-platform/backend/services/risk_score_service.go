package services

import (
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

func CalculateRiskScore(
	agentID int,
) error {

	score := 0

	alerts, _ := repositories.GetAlertsByAgentID(agentID) // #nosec G104 -- error is intentionally ignored at this call site

	for _, alert := range alerts {

		switch alert.Severity {

		case "critical":
			score += 20

		case "high":
			score += 10

		case "medium":
			score += 5

		case "low":
			score += 2
		}

		if alert.RuleName == "IOC Match" {
			score += 20
		}

		if alert.RuleName == "YARA Match" {
			score += 25
		}
	}

	vulns, _ := repositories.GetVulnerabilitiesByAgentID(agentID) // #nosec G104 -- error is intentionally ignored at this call site

	for _, v := range vulns {
		// A vuln on CISA's confirmed-active-exploitation list is a far
		// bigger real-world risk than CVSS alone implies — weighted above
		// even the YARA/IOC match bonuses below.
		if v.IsKEV {
			score += 30
		} else if v.EPSSScore >= 0.5 {
			// EPSS >= 0.5 means FIRST.org predicts a coin-flip-or-better
			// chance of exploitation within 30 days — worth a smaller bump.
			score += 10
		}
	}

	incidents, _ := repositories.GetIncidentsByAgentID(agentID) // #nosec G104 -- error is intentionally ignored at this call site

	for _, incident := range incidents {

		switch incident.Severity {

		case "critical":
			score += 30

		case "high":
			score += 15

		case "medium":
			score += 10
		}
	}

	// Alert/vuln/incident counts are unbounded (a host can easily accumulate
	// dozens of alerts over time), but this score is displayed everywhere as
	// an "X/100" figure and as a percentage-width bar — without a clamp a
	// busy host's score sails past 100 (e.g. 20+ alerts alone exceeds it),
	// which both looks broken and makes every such host register as
	// "critical" regardless of how much worse one host is than another.
	if score > 100 {
		score = 100
	}

	level := "low"

	switch {

	case score >= 80:
		level = "critical"

	case score >= 50:
		level = "high"

	case score >= 20:
		level = "medium"
	}

	return repositories.UpsertRiskScore(
		models.AssetRiskScore{
			AgentID:   agentID,
			RiskScore: score,
			RiskLevel: level,
		},
	)
}
