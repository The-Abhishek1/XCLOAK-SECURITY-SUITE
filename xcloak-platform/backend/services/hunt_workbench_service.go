package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// ── Hunt Templates ─────────────────────────────────────────────────────────

func CreateHuntTemplate(t models.HuntTemplate) (models.HuntTemplate, error) {
	err := database.WithTenantTx(context.Background(), t.TenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO hunt_templates
			  (tenant_id, name, description, mitre_tactic, mitre_technique, kql_query, schedule, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			RETURNING id, tenant_id, name, description, mitre_tactic, mitre_technique,
			          kql_query, schedule, is_active, created_by, created_at, updated_at`,
			t.TenantID, t.Name, t.Description, t.MitreTactic, t.MitreTechnique,
			t.KQLQuery, t.Schedule, t.CreatedBy,
		).Scan(&t.ID, &t.TenantID, &t.Name, &t.Description, &t.MitreTactic, &t.MitreTechnique,
			&t.KQLQuery, &t.Schedule, &t.IsActive, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
	})
	return t, err
}

func GetHuntTemplates(tenantID int) ([]models.HuntTemplate, error) {
	out := []models.HuntTemplate{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, tenant_id, name, description, mitre_tactic, mitre_technique,
			       kql_query, schedule, is_active, created_by, created_at, updated_at
			FROM hunt_templates WHERE tenant_id=$1 ORDER BY updated_at DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t models.HuntTemplate
			rows.Scan(&t.ID, &t.TenantID, &t.Name, &t.Description, &t.MitreTactic, &t.MitreTechnique, // #nosec G104 -- error is intentionally ignored at this call site
				&t.KQLQuery, &t.Schedule, &t.IsActive, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt)
			out = append(out, t)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func DeleteHuntTemplate(id, tenantID int) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`DELETE FROM hunt_templates WHERE id=$1 AND tenant_id=$2`, id, tenantID)
		return err
	})
}

// ── Hunt Runs ──────────────────────────────────────────────────────────────

func GetHuntRuns(tenantID int) ([]models.HuntRun, error) {
	var out []models.HuntRun
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, template_id, tenant_id, name, kql_query, status, hit_count,
			       findings::text, analyst, severity, notes, started_at, completed_at
			FROM hunt_runs WHERE tenant_id=$1 ORDER BY started_at DESC LIMIT 100`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		var scanErr error
		out, scanErr = scanHuntRuns(rows)
		return scanErr
	})
	return out, err
}

func GetHuntRun(id, tenantID int) (models.HuntRun, error) {
	var runs []models.HuntRun
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		row := tx.QueryRow(`
			SELECT id, template_id, tenant_id, name, kql_query, status, hit_count,
			       findings::text, analyst, severity, notes, started_at, completed_at
			FROM hunt_runs WHERE id=$1 AND tenant_id=$2`, id, tenantID)
		var scanErr error
		runs, scanErr = scanHuntRuns(&singleRow{r: row})
		return scanErr
	})
	if err != nil || len(runs) == 0 {
		return models.HuntRun{}, err
	}
	return runs[0], nil
}

func UpdateHuntRunNotes(id, tenantID int, notes, severity string) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			UPDATE hunt_runs SET notes=$1, severity=$2 WHERE id=$3 AND tenant_id=$4`,
			notes, severity, id, tenantID)
		return err
	})
}

// ExecuteHunt runs a KQL-lite query against endpoint_logs and saves results.
func ExecuteHunt(tenantID int, templateID *int, name, kqlQuery, analyst string) (models.HuntRun, error) {
	// Create run record
	var runID int
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO hunt_runs (tenant_id, template_id, name, kql_query, status, analyst)
			VALUES ($1,$2,$3,$4,'running',$5) RETURNING id`,
			tenantID, templateID, name, kqlQuery, analyst,
		).Scan(&runID)
	})
	if err != nil {
		return models.HuntRun{}, err
	}

	go func() {
		findings, hitCount := runKQLHunt(tenantID, kqlQuery)
		findingsJSON, _ := json.Marshal(findings) // #nosec G104 -- error is intentionally ignored at this call site
		now := time.Now()
		database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			_, err := tx.Exec(`
				UPDATE hunt_runs SET status='completed', hit_count=$1, findings=$2, completed_at=$3
				WHERE id=$4`, hitCount, string(findingsJSON), now, runID)
			return err
		})
		log.Printf("[Hunt] run #%d completed: %d hits", runID, hitCount)
	}()

	return GetHuntRun(runID, tenantID)
}

// runKQLHunt executes a search against endpoint_logs using the existing KQL parser.
func runKQLHunt(tenantID int, query string) ([]models.HuntFinding, int) {
	result, err := SearchLogs(LogSearchParams{
		TenantID: tenantID,
		Query:    query,
		Limit:    200,
	})
	if err != nil {
		log.Printf("[Hunt] KQL error: %v", err)
		return nil, 0
	}

	// models.Log has no Hostname field (only AgentID) — the frontend
	// findings list/IOC/TTP panels all render `hostname`, so every hunt run
	// through this path showed a permanently blank host column while the
	// IOC/TTP/Actor quick-hunt panels (which already join agents directly
	// in their own SQL) correctly showed real hostnames. Resolve hostnames
	// for the distinct agent IDs actually present in the results.
	hostnames := map[int]string{}
	if len(result.Logs) > 0 {
		agentIDs := []int{}
		seen := map[int]bool{}
		for _, r := range result.Logs {
			if !seen[r.AgentID] {
				seen[r.AgentID] = true
				agentIDs = append(agentIDs, r.AgentID)
			}
		}
		database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			rows, err := tx.Query(`SELECT id, hostname FROM agents WHERE tenant_id=$1 AND id = ANY($2)`, tenantID, pq.Array(agentIDs))
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id int
				var hostname string
				if rows.Scan(&id, &hostname) == nil {
					hostnames[id] = hostname
				}
			}
			return nil
		})
	}

	findings := []models.HuntFinding{}
	for _, r := range result.Logs {
		findings = append(findings, models.HuntFinding{
			LogID:     r.ID,
			AgentID:   r.AgentID,
			Hostname:  hostnames[r.AgentID],
			Source:    r.LogSource,
			Message:   r.LogMessage,
			Timestamp: r.CollectedAt.Format(time.RFC3339),
		})
	}
	return findings, len(findings)
}

// ── Scheduled Hunt Runner ──────────────────────────────────────────────────

func StartHuntScheduler() {
	go func() {
		for {
			time.Sleep(10 * time.Minute)
			tenantIDs, err := repositories.GetActiveTenantIDs()
			if err != nil {
				continue
			}
			for _, tid := range tenantIDs {
				var templates []models.HuntTemplate
				err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
					rows, err := tx.Query(`
						SELECT id, tenant_id, name, kql_query, schedule, created_by
						FROM hunt_templates
						WHERE tenant_id=$1 AND is_active=true AND schedule!='' AND schedule IS NOT NULL`, tid)
					if err != nil {
						return err
					}
					defer rows.Close()
					for rows.Next() {
						var t models.HuntTemplate
						rows.Scan(&t.ID, &t.TenantID, &t.Name, &t.KQLQuery, &t.Schedule, &t.CreatedBy) // #nosec G104 -- error is intentionally ignored at this call site
						templates = append(templates, t)
					}
					return nil
				})
				if err != nil {
					continue
				}
				for _, t := range templates {
					if shouldRunHunt(t.Schedule) {
						ExecuteHunt(t.TenantID, &t.ID, t.Name+" (scheduled)", t.KQLQuery, "scheduler") // #nosec G104 -- error is intentionally ignored at this call site
					}
				}
			}
		}
	}()
}

// shouldRunHunt uses the legacy hour-based hunt matcher.
func shouldRunHunt(schedule string) bool {
	now := time.Now()
	return scheduleFired(schedule, nil, now)
}

// scheduleFired returns true if the cron-like schedule should fire between
// lastSent (or epoch if nil) and now. Supports simple patterns:
//
//	"0 8 * * 1"  → Mondays at 08:00
//	"0 8 * * *"  → Daily at 08:00
//	"0 8 1 * *"  → Monthly on the 1st at 08:00
func scheduleFired(schedule string, lastSent *time.Time, now time.Time) bool {
	parts := strings.Fields(schedule)
	if len(parts) != 5 {
		return false
	}

	var since time.Time
	if lastSent != nil {
		since = *lastSent
	}

	// Walk each hour in [since+1h, now] and check if any matches the pattern.
	check := since.Truncate(time.Hour).Add(time.Hour)
	for !check.After(now) {
		if matchCronField(parts[1], check.Hour()) && // hour
			matchCronField(parts[2], check.Day()) && // day of month
			matchCronField(parts[3], int(check.Month())) && // month
			matchCronField(parts[4], int(check.Weekday())) { // day of week (0=Sun)
			return true
		}
		check = check.Add(time.Hour)
	}
	return false
}

func matchCronField(expr string, val int) bool {
	if expr == "*" {
		return true
	}
	var n int
	if _, err := fmt.Sscanf(expr, "%d", &n); err == nil {
		return n == val
	}
	return false
}

// ── Helpers ────────────────────────────────────────────────────────────────

type rowScanner interface {
	Scan(dest ...any) error
}

// singleRow adapts a *sql.Row (rowScanner) to rowsIface so scanHuntRuns can
// handle both the list (*sql.Rows) and single-row (*sql.Row) cases. Next()
// must only report true once — a prior version always returned true, so
// scanHuntRuns's `for rows.Next()` never terminated: every call after the
// first re-scanned an already-closed *sql.Row (silently erroring, since
// scanHuntRuns doesn't check Scan's return value) and kept appending
// zero-valued HuntRuns forever. GetHuntRun calls this on every single hunt
// run fetch — including every status-poll request — so a single request
// would spin in a tight, allocation-only loop until the process was
// OOM-killed (confirmed live: one request took RSS from ~50MB to 3GB+ in
// under a minute).
type singleRow struct {
	r    rowScanner
	done bool
}

func (s *singleRow) Next() bool {
	if s.done {
		return false
	}
	s.done = true
	return true
}
func (s *singleRow) Scan(d ...any) error { return s.r.Scan(d...) }
func (s *singleRow) Close() error        { return nil }

type rowsIface interface {
	Next() bool
	Scan(dest ...any) error
	Close() error
}

func scanHuntRuns(rows rowsIface) ([]models.HuntRun, error) {
	defer rows.Close()
	out := []models.HuntRun{}
	for rows.Next() {
		var r models.HuntRun
		var findingsJSON string
		if err := rows.Scan(&r.ID, &r.TemplateID, &r.TenantID, &r.Name, &r.KQLQuery,
			&r.Status, &r.HitCount, &findingsJSON, &r.Analyst, &r.Severity,
			&r.Notes, &r.StartedAt, &r.CompletedAt); err != nil {
			return out, err
		}
		json.Unmarshal([]byte(findingsJSON), &r.Findings) // #nosec G104 -- error is intentionally ignored at this call site
		if r.Findings == nil {
			r.Findings = []models.HuntFinding{}
		}
		out = append(out, r)
	}
	return out, nil
}
