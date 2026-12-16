package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

var ErrFIMReviewChanged = errors.New("file change is no longer pending review")

const fimAlertsOrder = ` ORDER BY (review_state='pending') DESC, created_at DESC, id DESC LIMIT 100`

const fimBaselineColumns = `id, agent_id, file_path, sha256_hash, COALESCE(file_size,0),
	COALESCE(file_mode,''), COALESCE(file_uid,0), COALESCE(file_gid,0), mod_time, created_at`
const fimAlertColumns = `id, agent_id, file_path, change_type, COALESCE(old_hash,''),
	COALESCE(new_hash,''), COALESCE(old_mode,''), COALESCE(new_mode,''), COALESCE(old_uid,0),
	COALESCE(new_uid,0), old_gid, new_gid, new_file_size, new_mod_time, review_state, created_at`

func scanFIMBaseline(rows *sql.Rows) (models.FIMBaseline, error) {
	var b models.FIMBaseline
	err := rows.Scan(&b.ID, &b.AgentID, &b.FilePath, &b.SHA256, &b.FileSize,
		&b.FileMode, &b.FileUID, &b.FileGID, &b.ModTime, &b.CreatedAt)
	return b, err
}

func scanFIMAlert(row interface{ Scan(...any) error }) (models.FIMAlert, error) {
	var a models.FIMAlert
	err := row.Scan(&a.ID, &a.AgentID, &a.FilePath, &a.ChangeType, &a.OldHash, &a.NewHash,
		&a.OldMode, &a.NewMode, &a.OldUID, &a.NewUID, &a.OldGID, &a.NewGID,
		&a.NewFileSize, &a.NewModTime, &a.ReviewState, &a.CreatedAt)
	return a, err
}

func GetFIMBaseline(agentID int) ([]models.FIMBaseline, error) {
	return queryAgentSnapshot(strconv.Itoa(agentID), `SELECT `+fimBaselineColumns+`
		FROM fim_baselines WHERE agent_id=$1 AND tenant_id=$2 ORDER BY file_path`, scanFIMBaseline)
}

func GetFIMAlerts(agentID string) ([]models.FIMAlert, error) {
	return queryAgentSnapshot(agentID, `SELECT `+fimAlertColumns+`
		FROM fim_alerts WHERE agent_id=$1 AND tenant_id=$2`+fimAlertsOrder,
		func(rows *sql.Rows) (models.FIMAlert, error) { return scanFIMAlert(rows) })
}

func GetFIMBaselineView(ctx context.Context, agentID, tenantID int) (models.FIMBaselineView, error) {
	view := models.FIMBaselineView{Files: []models.FIMBaseline{}}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var receipt []byte
		if err := tx.QueryRowContext(ctx, `SELECT fim_scan_receipt FROM agents
			WHERE id=$1 AND tenant_id=$2 FOR SHARE`, agentID, tenantID).Scan(&receipt); err != nil {
			return err
		}
		if receipt != nil {
			if err := json.Unmarshal(receipt, &view.Scan); err != nil {
				return err
			}
		}
		state := FIMTransaction{ctx: ctx, tx: tx, agentID: agentID, tenantID: tenantID}
		files, err := state.Baselines()
		if err != nil {
			return err
		}
		view.Files = files
		rows, err := tx.QueryContext(ctx, `SELECT `+fimAlertColumns+`
			FROM fim_alerts WHERE agent_id=$1 AND tenant_id=$2`+fimAlertsOrder, agentID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		view.Alerts = []models.FIMAlert{}
		for rows.Next() {
			alert, err := scanFIMAlert(rows)
			if err != nil {
				return err
			}
			view.Alerts = append(view.Alerts, alert)
		}
		return rows.Err()
	})
	return view, err
}

// FIMTransaction serializes scanning and review for an individual agent.
type FIMTransaction struct {
	ctx                 context.Context
	tx                  *sql.Tx
	agentID             int
	tenantID            int
	BaselineInitialized bool
}

func WithFIMTransaction(ctx context.Context, agentID, tenantID int, fn func(FIMTransaction) error) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		state := FIMTransaction{ctx: ctx, tx: tx, agentID: agentID, tenantID: tenantID}
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE((fim_scan_receipt->>'baseline_initialized')::boolean,false) FROM agents
			WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, agentID, tenantID).Scan(&state.BaselineInitialized); err != nil {
			return err
		}
		return fn(state)
	})
}

func (s FIMTransaction) Baselines() ([]models.FIMBaseline, error) {
	rows, err := s.tx.QueryContext(s.ctx, `SELECT `+fimBaselineColumns+`
		FROM fim_baselines WHERE agent_id=$1 AND tenant_id=$2 ORDER BY file_path`, s.agentID, s.tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	files := []models.FIMBaseline{}
	for rows.Next() {
		file, err := scanFIMBaseline(rows)
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	return files, rows.Err()
}

func (s FIMTransaction) Pending() (map[string]models.FIMAlert, error) {
	rows, err := s.tx.QueryContext(s.ctx, `SELECT `+fimAlertColumns+`
		FROM fim_alerts WHERE agent_id=$1 AND tenant_id=$2 AND review_state='pending'`,
		s.agentID, s.tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pending := make(map[string]models.FIMAlert)
	for rows.Next() {
		change, err := scanFIMAlert(rows)
		if err != nil {
			return nil, err
		}
		pending[change.FilePath] = change
	}
	return pending, rows.Err()
}

func (s FIMTransaction) StoreBaseline(f models.FIMFileEntry) error {
	_, err := s.tx.ExecContext(s.ctx, `INSERT INTO fim_baselines
		(agent_id, tenant_id, file_path, sha256_hash, file_size, file_mode, file_uid, file_gid, mod_time)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (agent_id, file_path) DO UPDATE
		SET sha256_hash=EXCLUDED.sha256_hash, file_size=EXCLUDED.file_size, file_mode=EXCLUDED.file_mode,
		    file_uid=EXCLUDED.file_uid, file_gid=EXCLUDED.file_gid, mod_time=EXCLUDED.mod_time, created_at=now()
		WHERE fim_baselines.tenant_id=EXCLUDED.tenant_id`, s.agentID, s.tenantID,
		f.FilePath, f.SHA256, f.FileSize, f.Mode, f.UID, f.GID, f.ModTime)
	return err
}

func (s FIMTransaction) RecordChange(a models.FIMAlert) (models.FIMAlert, error) {
	a.AgentID = s.agentID
	err := s.tx.QueryRowContext(s.ctx, `INSERT INTO fim_alerts
		(agent_id, tenant_id, file_path, change_type, old_hash, new_hash, old_mode, new_mode,
		 old_uid, new_uid, old_gid, new_gid, new_file_size, new_mod_time, review_state)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'pending') RETURNING id`,
		s.agentID, s.tenantID, a.FilePath, a.ChangeType, a.OldHash, a.NewHash, a.OldMode, a.NewMode,
		a.OldUID, a.NewUID, a.OldGID, a.NewGID, a.NewFileSize, a.NewModTime).Scan(&a.ID)
	return a, err
}

func (s FIMTransaction) FinishReview(id int, state string) error {
	result, err := s.tx.ExecContext(s.ctx, `UPDATE fim_alerts SET review_state=$1
		WHERE id=$2 AND agent_id=$3 AND tenant_id=$4 AND review_state='pending'`,
		state, id, s.agentID, s.tenantID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return ErrFIMReviewChanged
	}
	return err
}

func (s FIMTransaction) StoreReceipt(receipt models.FIMScanReceipt) error {
	if err := s.tx.QueryRowContext(s.ctx, `SELECT clock_timestamp()`).Scan(&receipt.ReceivedAt); err != nil {
		return err
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	_, err = s.tx.ExecContext(s.ctx, `UPDATE agents SET fim_scan_receipt=$3::jsonb
		WHERE id=$1 AND tenant_id=$2`, s.agentID, s.tenantID, string(raw))
	return err
}

func AcceptFIMChange(ctx context.Context, agentID, tenantID, alertID int, path, actor string) (string, error) {
	details := fmt.Sprintf("Accepted FIM change %d for %s on agent %d", alertID, path, agentID)
	err := WithFIMTransaction(ctx, agentID, tenantID, func(s FIMTransaction) error {
		a, err := scanFIMAlert(s.tx.QueryRowContext(ctx, `SELECT `+fimAlertColumns+`
			FROM fim_alerts WHERE id=$1 AND agent_id=$2 AND tenant_id=$3
			  AND file_path=$4 AND review_state='pending'`, alertID, agentID, tenantID, path))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFIMReviewChanged
		}
		if err != nil {
			return err
		}
		if a.ChangeType == "deleted" {
			_, err = s.tx.ExecContext(ctx, `DELETE FROM fim_baselines
				WHERE agent_id=$1 AND tenant_id=$2 AND file_path=$3`, agentID, tenantID, path)
		} else {
			err = s.StoreBaseline(models.FIMFileEntry{FilePath: path, SHA256: a.NewHash, Mode: a.NewMode,
				UID: a.NewUID, GID: a.NewGID, FileSize: a.NewFileSize, ModTime: a.NewModTime})
		}
		if err != nil {
			return err
		}
		if err := s.FinishReview(alertID, "accepted"); err != nil {
			return err
		}
		_, err = s.tx.ExecContext(ctx, `INSERT INTO audit_logs (tenant_id,action,details,username)
			VALUES ($1,'FIM_BASELINE_ACCEPTED',$2,left($3,100))`, tenantID, details, actor)
		return err
	})
	return details, err
}
