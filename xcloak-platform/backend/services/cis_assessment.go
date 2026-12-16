package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

const cisAssessmentMaxAge = 7 * time.Hour

type CISCounts struct {
	Pass     int      `json:"pass"`
	Fail     int      `json:"fail"`
	Warn     int      `json:"warn"`
	Unknown  int      `json:"unknown"`
	Total    int      `json:"total"`
	Assessed int      `json:"assessed"`
	Score    *float64 `json:"score"`
	Coverage *float64 `json:"coverage"`
}

func (c *CISCounts) add(status string) {
	c.Total++
	switch status {
	case "pass":
		c.Pass++
	case "fail":
		c.Fail++
	case "warn":
		c.Warn++
	default:
		c.Unknown++
	}
}

func (c *CISCounts) compute() {
	c.Assessed = c.Pass + c.Fail
	if c.Assessed > 0 {
		value := float64(c.Pass) * 100 / float64(c.Assessed)
		c.Score = &value
	}
	if c.Total > 0 {
		value := float64(c.Assessed) * 100 / float64(c.Total)
		c.Coverage = &value
	}
}

func countCISFindings(findings []CISFinding) CISCounts {
	var counts CISCounts
	for _, f := range findings {
		counts.add(f.Status)
	}
	counts.compute()
	return counts
}

type CISEvidenceSource struct {
	Source     string     `json:"source"`
	State      string     `json:"state"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

type CISAssessment struct {
	CISCounts
	AgentID     int                 `json:"agent_id"`
	Platform    string              `json:"platform"`
	ReviewState string              `json:"review_state"`
	CheckedAt   *time.Time          `json:"checked_at"`
	Inputs      []CISEvidenceSource `json:"inputs"`
	Findings    []CISFinding        `json:"findings"`
}

type cisSnapshot struct {
	platform              string
	checkedAt             time.Time
	inputs                []CISEvidenceSource
	packages              map[string]bool
	packageComplete       bool
	services              map[string]bool
	indeterminateServices map[string]bool
	servicesCurrent       bool
	users                 []agentUser
	usersCurrent          bool
	linuxPolicy           *models.LinuxPolicyEvidence
	windowsPolicy         *models.WindowsPolicyEvidence
}

type agentUser struct {
	username string
	uid      int
	shell    string
}

func loadCISSnapshot(ctx context.Context, tx *sql.Tx, agentID, tenantID int) (cisSnapshot, error) {
	var result cisSnapshot
	var os string
	var agent models.Agent
	var packageRaw, postureRaw, collectorRaw []byte
	var postureAt *time.Time
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(os,''), clock_timestamp(),
		COALESCE(last_seen,TIMESTAMP 'epoch') AT TIME ZONE 'UTC', credential_rotated_at, COALESCE(platform_category,'other'),
		package_source_health, desktop_posture, desktop_posture_at, collector_health
		FROM agents WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, agentID, tenantID).Scan(
		&os, &result.checkedAt, &agent.LastSeen, &agent.CredentialRotatedAt, &agent.PlatformCategory,
		&packageRaw, &postureRaw, &postureAt, &collectorRaw)
	if err != nil {
		return result, err
	}
	result.platform = ClassifyOS(os)
	var posture models.DesktopPosture
	if err := decodeCISColumn(postureRaw, &posture); err != nil {
		return result, err
	}
	agent.PlatformCategory = result.platform
	source := CISEvidenceSource{Source: "local_policy", State: "unavailable", ObservedAt: postureAt}
	switch {
	case postureAt == nil:
	case result.checkedAt.Sub(*postureAt) >= 12*time.Minute ||
		AgentHeartbeatState(result.checkedAt, agent.LastSeen, agent.PlatformCategory, agent.CredentialRotatedAt) != "current" ||
		(agent.CredentialRotatedAt != nil && postureAt.Before(*agent.CredentialRotatedAt)):
		source.State = "stale"
	case result.platform == "linux" && posture.LinuxPolicy != nil:
		source.State, result.linuxPolicy = "current", posture.LinuxPolicy
	case result.platform == "windows" && posture.WindowsPolicy != nil:
		source.State, result.windowsPolicy = "current", posture.WindowsPolicy
	}
	result.inputs = append(result.inputs, source)

	if result.platform != "linux" {
		return result, nil
	}
	var collectors map[string]models.CollectorReport
	if err := decodeCISColumn(collectorRaw, &collectors); err != nil {
		return result, err
	}
	if err := readCISPackages(ctx, tx, tenantID, agentID, packageRaw, &result); err != nil {
		return result, err
	}
	if err := readCISServices(ctx, tx, tenantID, agentID, agent.LastSeen, collectors["services"], &result); err != nil {
		return result, err
	}
	err = readCISUsers(ctx, tx, tenantID, agentID, agent.LastSeen, collectors["users"], &result)
	return result, err
}

func decodeCISColumn(raw []byte, target any) error {
	if len(raw) != 0 {
		return json.Unmarshal(raw, target)
	}
	return nil
}

func collectorEvidence(name string, receipt *time.Time, now, lastSeen time.Time, maxAge time.Duration, report models.CollectorReport) CISEvidenceSource {
	result := CISEvidenceSource{Source: name, State: "unavailable", ObservedAt: receipt}
	if receipt == nil {
		return result
	}
	switch {
	case now.Sub(*receipt) > maxAge:
		result.State = "stale"
	case (report.State == "failed" || report.State == "pending") &&
		lastSeen.Add(-time.Duration(report.StateAgeSeconds)*time.Second).After(receipt.Add(time.Second)):
		result.State = "unavailable"
	default:
		result.State = "current"
	}
	return result
}

func readCISPackages(ctx context.Context, tx *sql.Tx, tenantID, agentID int, raw []byte, snapshot *cisSnapshot) error {
	var health map[string]models.PackageSourceHealth
	if err := decodeCISColumn(raw, &health); err != nil {
		return err
	}
	const maxAge = 6*time.Hour + time.Minute
	var currentSources []string
	complete := true
	for _, name := range []string{"dpkg", "rpm", "pacman"} {
		report, ok := health[name]
		source := CISEvidenceSource{Source: "packages_" + name, State: "unavailable", ObservedAt: report.LastSuccess}
		switch {
		case !ok || snapshot.checkedAt.Sub(report.CheckedAt) > maxAge:
			if ok {
				source.State = "stale"
			}
			complete = false
		case report.State == "unavailable":
			source.State = "source_unavailable"
		case report.State != "collected" || report.LastSuccess == nil || snapshot.checkedAt.Sub(*report.LastSuccess) > maxAge:
			complete = false
		default:
			source.State = "current"
			currentSources = append(currentSources, name)
		}
		snapshot.inputs = append(snapshot.inputs, source)
	}
	if len(currentSources) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT lower(btrim(package_name)) FROM endpoint_packages
		WHERE agent_id=$1 AND tenant_id=$2 AND source=ANY($3) AND collected_at >= $4::timestamptz AT TIME ZONE 'UTC'`,
		agentID, tenantID, pq.Array(currentSources), snapshot.checkedAt.Add(-maxAge))
	if err != nil {
		return err
	}
	defer rows.Close()
	snapshot.packages = make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		snapshot.packages[name] = true
	}
	snapshot.packageComplete = complete
	return rows.Err()
}

func readCISServices(ctx context.Context, tx *sql.Tx, tenantID, agentID int, lastSeen time.Time, report models.CollectorReport, snapshot *cisSnapshot) error {
	var at *time.Time
	if err := tx.QueryRowContext(ctx, `SELECT GREATEST(a.service_snapshot_at,
		    (SELECT max(s.collected_at) AT TIME ZONE 'UTC' FROM endpoint_services s WHERE s.agent_id=a.id AND s.tenant_id=a.tenant_id))
		FROM agents a WHERE a.id=$1 AND a.tenant_id=$2`, agentID, tenantID).Scan(&at); err != nil {
		return err
	}
	source := collectorEvidence("services", at, snapshot.checkedAt, lastSeen, 16*time.Minute, report)
	snapshot.inputs = append(snapshot.inputs, source)
	if source.State != "current" {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT lower(btrim(service_name)), lower(btrim(COALESCE(service_state,'')))
		FROM endpoint_services WHERE agent_id=$1 AND tenant_id=$2`, agentID, tenantID)
	if err != nil {
		return err
	}
	defer rows.Close()
	snapshot.services = make(map[string]bool)
	snapshot.indeterminateServices = make(map[string]bool)
	snapshot.servicesCurrent = true
	for rows.Next() {
		var name, state string
		if err := rows.Scan(&name, &state); err != nil {
			return err
		}
		name = strings.TrimSuffix(name, ".service")
		name, _, _ = strings.Cut(name, "@")
		switch state {
		case "running", "started":
			snapshot.services[name] = true
		case "dead", "stopped", "exited", "failed", "inactive":
		default:
			snapshot.indeterminateServices[name] = true
		}
	}
	return rows.Err()
}

func readCISUsers(ctx context.Context, tx *sql.Tx, tenantID, agentID int, lastSeen time.Time, report models.CollectorReport, snapshot *cisSnapshot) error {
	var at *time.Time
	if err := tx.QueryRowContext(ctx, `SELECT max(collected_at) AT TIME ZONE 'UTC'
		FROM endpoint_users WHERE agent_id=$1 AND tenant_id=$2`, agentID, tenantID).Scan(&at); err != nil {
		return err
	}
	source := collectorEvidence("local_accounts", at, snapshot.checkedAt, lastSeen, 31*time.Minute, report)
	snapshot.inputs = append(snapshot.inputs, source)
	if source.State != "current" {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(username,''), COALESCE(uid,-1), COALESCE(shell,'')
		FROM endpoint_users WHERE agent_id=$1 AND tenant_id=$2`, agentID, tenantID)
	if err != nil {
		return err
	}
	defer rows.Close()
	snapshot.usersCurrent = true
	for rows.Next() {
		var u agentUser
		if err := rows.Scan(&u.username, &u.uid, &u.shell); err != nil {
			return err
		}
		snapshot.users = append(snapshot.users, u)
	}
	return rows.Err()
}

func writeCISAssessment(ctx context.Context, tx *sql.Tx, tenantID, agentID int, assessment CISAssessment) error {
	rows, err := json.Marshal(assessment.Findings)
	if err != nil {
		return err
	}
	// Replace the assessment as a single unit while retaining stable finding
	// IDs for controls present in both versions of the catalog.
	if _, err := tx.ExecContext(ctx, `INSERT INTO cis_findings AS f
		(tenant_id,agent_id,control_id,platform,profile,category,title,status,severity,description,evidence,remediation,checked_at)
		SELECT $1,$2,r.control_id,r.platform,r.profile,r.category,r.title,r.status,r.severity,r.description,r.evidence,r.remediation,$3
		FROM jsonb_to_recordset($4::jsonb) AS r(control_id text,platform text,profile text,category text,title text,
			status text,severity text,description text,evidence text,remediation text)
		ON CONFLICT (agent_id,control_id) DO UPDATE SET
			platform=EXCLUDED.platform,profile=EXCLUDED.profile,category=EXCLUDED.category,title=EXCLUDED.title,
			status=EXCLUDED.status,severity=EXCLUDED.severity,description=EXCLUDED.description,evidence=EXCLUDED.evidence,
			remediation=EXCLUDED.remediation,checked_at=EXCLUDED.checked_at WHERE f.tenant_id=EXCLUDED.tenant_id`,
		tenantID, agentID, assessment.CheckedAt, string(rows)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cis_findings
		WHERE tenant_id=$1 AND agent_id=$2 AND checked_at<>$3`, tenantID, agentID, assessment.CheckedAt); err != nil {
		return err
	}
	inputs, err := json.Marshal(assessment.Inputs)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE agents SET cis_assessment_at=$3,cis_assessment=$4::jsonb
		WHERE tenant_id=$1 AND id=$2`, tenantID, agentID, assessment.CheckedAt, string(inputs))
	return err
}

func GetCISAssessment(ctx context.Context, tenantID, agentID int) (CISAssessment, error) {
	result := CISAssessment{AgentID: agentID, Findings: []CISFinding{}, Inputs: []CISEvidenceSource{}}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var raw []byte
		var os string
		var now time.Time
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(os,''), cis_assessment_at,cis_assessment,clock_timestamp()
			FROM agents WHERE tenant_id=$1 AND id=$2 FOR SHARE`, tenantID, agentID).
			Scan(&os, &result.CheckedAt, &raw, &now); err != nil {
			return err
		}
		result.Platform = ClassifyOS(os)
		if result.Platform != "linux" && result.Platform != "windows" {
			result.ReviewState = "unsupported"
			return nil
		}
		if err := decodeCISColumn(raw, &result.Inputs); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT control_id,platform,profile,category,title,status,severity,description,evidence,remediation,checked_at
			FROM cis_findings WHERE tenant_id=$1 AND agent_id=$2 AND platform=$3 AND ($4::timestamptz IS NULL OR checked_at=$4)
			ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, category,control_id`,
			tenantID, agentID, result.Platform, result.CheckedAt)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f CISFinding
			if err := rows.Scan(&f.ID, &f.Platform, &f.Profile, &f.Category, &f.Title, &f.Status, &f.Severity,
				&f.Description, &f.Evidence, &f.Remediation, &f.CheckedAt); err != nil {
				return err
			}
			result.Findings = append(result.Findings, f)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		switch {
		case len(result.Findings) == 0:
			result.ReviewState = "not_assessed"
		case result.CheckedAt == nil:
			result.ReviewState = "legacy"
			for i := range result.Findings {
				result.Findings[i].Status = "unknown"
				result.Findings[i].Evidence = "Reassess this control using current endpoint evidence."
			}
		case now.Sub(*result.CheckedAt) > cisAssessmentMaxAge:
			result.ReviewState = "stale"
		default:
			result.ReviewState = "assessed"
		}
		result.CISCounts = countCISFindings(result.Findings)
		return nil
	})
	return result, err
}

type CISControlSummary struct {
	ControlID string `json:"control_id"`
	Title     string `json:"title"`
	Category  string `json:"category"`
	Platform  string `json:"platform"`
	Severity  string `json:"severity"`
	CISCounts
}

func GetCISFleetSummary(ctx context.Context, tenantID int) (CISCounts, []CISControlSummary, error) {
	var totals CISCounts
	controls := []CISControlSummary{}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT f.control_id,max(f.title),max(f.category),f.platform,max(f.severity),
		       count(*) FILTER(WHERE f.status='pass'),count(*) FILTER(WHERE f.status='fail'),
		       count(*) FILTER(WHERE f.status='warn'),count(*) FILTER(WHERE f.status='unknown'),count(*)
			FROM cis_findings f JOIN agents a ON a.id=f.agent_id AND a.tenant_id=f.tenant_id
			WHERE f.tenant_id=$1 AND a.cis_assessment_at=f.checked_at AND f.checked_at > $2
			  AND f.platform=a.platform_category
			GROUP BY f.control_id,f.platform ORDER BY f.platform,f.control_id`, tenantID, time.Now().Add(-cisAssessmentMaxAge))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var control CISControlSummary
			if err := rows.Scan(&control.ControlID, &control.Title, &control.Category, &control.Platform, &control.Severity,
				&control.Pass, &control.Fail, &control.Warn, &control.Unknown, &control.Total); err != nil {
				return err
			}
			control.compute()
			controls = append(controls, control)
			totals.Pass += control.Pass
			totals.Fail += control.Fail
			totals.Warn += control.Warn
			totals.Unknown += control.Unknown
			totals.Total += control.Total
		}
		return rows.Err()
	})
	totals.compute()
	return totals, controls, err
}
