package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

const AnomalyRunLease = 135 * time.Second

var ErrAnomalyRunInProgress = errors.New("an endpoint assessment is already running")
var ErrAnomalyRunSuperseded = errors.New("a newer endpoint assessment has started")

type AnomalyInputData struct {
	Input       models.AnomalyInput
	Processes   []string
	Connections []AnomalyConnection
}

type AnomalyConnection struct {
	Protocol string
	State    string
	Remote   string
}

type anomalyInputSpec struct {
	kind   string
	query  string
	maxAge time.Duration
}

// StartAnomalyAssessment reads a coherent inventory sample and records the run
// before contacting the provider. Snapshot uploads lock this same agent row.
func StartAnomalyAssessment(ctx context.Context, tenantID, agentID int, run *models.AnomalyAssessment) ([]AnomalyInputData, error) {
	var data []AnomalyInputData
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		state, now, err := readAnomalyState(ctx, tx, tenantID, agentID, "FOR UPDATE")
		if err != nil {
			return err
		}
		if attempt := state.LastAttempt; attempt != nil &&
			attempt.Status == "running" && now.Sub(attempt.StartedAt) < AnomalyRunLease {
			return ErrAnomalyRunInProgress
		}
		run.StartedAt = now
		data, err = readAnomalyInputs(ctx, tx, tenantID, agentID, now)
		if err != nil {
			return err
		}
		run.Inputs = make([]models.AnomalyInput, 0, len(data))
		for _, item := range data {
			run.Inputs = append(run.Inputs, item.Input)
		}
		state.LastAttempt = run
		return writeAnomalyState(ctx, tx, tenantID, agentID, state)
	})
	return data, err
}

func readAnomalyInputs(ctx context.Context, tx *sql.Tx, tenantID, agentID int, now time.Time) ([]AnomalyInputData, error) {
	specs := []anomalyInputSpec{
		{"process", `SELECT count(*), max(collected_at) AT TIME ZONE 'UTC'
			FROM endpoint_processes WHERE agent_id=$1 AND tenant_id=$2`, 6 * time.Minute},
		{"connection", `SELECT count(c.id), GREATEST(a.connection_snapshot_at, max(c.collected_at) AT TIME ZONE 'UTC')
			FROM agents a LEFT JOIN endpoint_connections c ON c.agent_id=a.id AND c.tenant_id=a.tenant_id
			WHERE a.id=$1 AND a.tenant_id=$2 GROUP BY a.id`, 6 * time.Minute},
		{"user", `SELECT count(*), max(collected_at) AT TIME ZONE 'UTC'
			FROM endpoint_users WHERE agent_id=$1 AND tenant_id=$2`, 31 * time.Minute},
	}
	inputs := make([]AnomalyInputData, 0, len(specs))
	for _, spec := range specs {
		entry := AnomalyInputData{Input: models.AnomalyInput{Kind: spec.kind}}
		if err := tx.QueryRowContext(ctx, spec.query, agentID, tenantID).
			Scan(&entry.Input.Observed, &entry.Input.ReceivedAt); err != nil {
			return nil, err
		}
		switch {
		case entry.Input.ReceivedAt == nil:
			entry.Input.Status = "unavailable"
		case now.Sub(*entry.Input.ReceivedAt) > spec.maxAge:
			entry.Input.Status = "stale"
		default:
			entry.Input.Status = "fresh"
		}

		if entry.Input.Status == "fresh" {
			var err error
			switch spec.kind {
			case "process":
				entry.Processes, err = anomalyProcessNames(ctx, tx, tenantID, agentID)
			case "connection":
				entry.Connections, err = anomalyConnections(ctx, tx, tenantID, agentID)
			}
			if err != nil {
				return nil, err
			}
		}
		inputs = append(inputs, entry)
	}
	return inputs, nil
}

func anomalyProcessNames(ctx context.Context, tx *sql.Tx, tenantID, agentID int) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT left(process_name, 255) FROM endpoint_processes
		WHERE agent_id=$1 AND tenant_id=$2 AND process_name <> ''
		GROUP BY left(process_name, 255) ORDER BY max(id) DESC LIMIT 30`, agentID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sample []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		sample = append(sample, name)
	}
	return sample, rows.Err()
}

func anomalyConnections(ctx context.Context, tx *sql.Tx, tenantID, agentID int) ([]AnomalyConnection, error) {
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(protocol,''), COALESCE(state,''), COALESCE(remote_address,'')
		FROM endpoint_connections WHERE agent_id=$1 AND tenant_id=$2 ORDER BY id DESC LIMIT 80`, agentID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sample []AnomalyConnection
	for rows.Next() {
		var connection AnomalyConnection
		if err := rows.Scan(&connection.Protocol, &connection.State, &connection.Remote); err != nil {
			return nil, err
		}
		sample = append(sample, connection)
	}
	return sample, rows.Err()
}

func FinishAnomalyAssessment(ctx context.Context, tenantID, agentID int, run *models.AnomalyAssessment, findings []models.AnomalyFinding) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		state, now, err := readAnomalyState(ctx, tx, tenantID, agentID, "FOR UPDATE")
		if err != nil {
			return err
		}
		if state.LastAttempt == nil || state.LastAttempt.ID != run.ID || state.LastAttempt.Status != "running" {
			return ErrAnomalyRunSuperseded
		}

		for i := range findings {
			f := &findings[i]
			f.AssessmentID = run.ID
			err := tx.QueryRowContext(ctx, `INSERT INTO anomaly_findings
				(agent_id, tenant_id, assessment_id, finding_type, description, severity, score, source, raw_context)
				VALUES ($1,$2,$3,$4,$5,$6,0,'ai',$7) RETURNING id, created_at`,
				agentID, tenantID, run.ID, f.FindingType, f.Description, f.Severity, string(f.RawContext)).
				Scan(&f.ID, &f.CreatedAt)
			if err != nil {
				return err
			}
		}

		run.FinishedAt, run.FindingCount = &now, len(findings)
		state.LastAttempt = run
		if run.Status == "complete" {
			state.LastComplete = run
		}
		return writeAnomalyState(ctx, tx, tenantID, agentID, state)
	})
}

func GetAnomalyAssessment(ctx context.Context, tenantID, agentID int) (models.AnomalyAssessmentView, error) {
	view := models.AnomalyAssessmentView{Findings: []models.AnomalyFinding{}, History: []models.AnomalyFinding{}}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		state, now, err := readAnomalyState(ctx, tx, tenantID, agentID, "FOR SHARE")
		if err != nil {
			return err
		}
		if attempt := state.LastAttempt; attempt != nil && attempt.Status == "running" && now.Sub(attempt.StartedAt) >= AnomalyRunLease {
			attempt.Status = "interrupted"
		}
		view.AnomalyAssessmentState = state
		var current any
		if state.LastComplete != nil {
			current = state.LastComplete.ID
			view.Findings, err = readAnomalyFindings(ctx, tx, `
				WHERE tenant_id=$1 AND agent_id=$2 AND assessment_id=$3 ORDER BY id LIMIT 8`, tenantID, agentID, current)
			if err != nil {
				return err
			}
		}
		view.History, err = readAnomalyFindings(ctx, tx, `
			WHERE tenant_id=$1 AND agent_id=$2 AND assessment_id IS DISTINCT FROM $3::uuid
			ORDER BY created_at DESC, id DESC LIMIT 50`, tenantID, agentID, current)
		return err
	})
	return view, err
}

func GetAnomalyFindings(ctx context.Context, tenantID, agentID int) ([]models.AnomalyFinding, error) {
	var findings []models.AnomalyFinding
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var err error
		if agentID > 0 {
			findings, err = readAnomalyFindings(ctx, tx, `
				WHERE tenant_id=$1 AND agent_id=$2 ORDER BY created_at DESC, id DESC LIMIT 50`, tenantID, agentID)
		} else {
			findings, err = readAnomalyFindings(ctx, tx, `
				WHERE tenant_id=$1 ORDER BY created_at DESC, id DESC LIMIT 100`, tenantID)
		}
		return err
	})
	return findings, err
}

func readAnomalyState(ctx context.Context, tx *sql.Tx, tenantID, agentID int, lock string) (models.AnomalyAssessmentState, time.Time, error) {
	var state models.AnomalyAssessmentState
	var raw []byte
	var now time.Time
	// #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
	err := tx.QueryRowContext(ctx, `SELECT anomaly_assessment, clock_timestamp()
		FROM agents WHERE id=$1 AND tenant_id=$2 `+lock, agentID, tenantID).Scan(&raw, &now)
	if err == nil && raw != nil {
		err = json.Unmarshal(raw, &state)
	}
	return state, now, err
}

func writeAnomalyState(ctx context.Context, tx *sql.Tx, tenantID, agentID int, state models.AnomalyAssessmentState) error {
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE agents SET anomaly_assessment=$3::jsonb WHERE id=$1 AND tenant_id=$2`,
		agentID, tenantID, string(encoded))
	return err
}

func readAnomalyFindings(ctx context.Context, tx *sql.Tx, where string, args ...any) ([]models.AnomalyFinding, error) {
	// #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
	rows, err := tx.QueryContext(ctx, `SELECT id, agent_id, COALESCE(finding_type,''), COALESCE(description,''), COALESCE(severity,'unknown'),
		COALESCE(score,0), COALESCE(acknowledged,false), COALESCE(source,'ai'), COALESCE(raw_context,'null'::jsonb),
		created_at, COALESCE(assessment_id::text,'') FROM anomaly_findings `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	findings := []models.AnomalyFinding{}
	for rows.Next() {
		var f models.AnomalyFinding
		if err := rows.Scan(&f.ID, &f.AgentID, &f.FindingType, &f.Description, &f.Severity, &f.Score,
			&f.Acknowledged, &f.Source, &f.RawContext, &f.CreatedAt, &f.AssessmentID); err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}
