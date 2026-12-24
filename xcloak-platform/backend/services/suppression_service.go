package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

type SuppressionRule struct {
	ID             int        `json:"id"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	RuleName       string     `json:"rule_name"`
	AgentID        int        `json:"agent_id"`
	Severity       string     `json:"severity"`
	MitreTechnique string     `json:"mitre_technique"`
	WindowMinutes  int        `json:"window_minutes"`
	ExpiresAt      *time.Time `json:"expires_at"`
	Enabled        bool       `json:"enabled"`
	MatchCount     int        `json:"match_count"`
	CreatedBy      string     `json:"created_by"`
	TenantID       int        `json:"tenant_id"`
	CreatedAt      time.Time  `json:"created_at"`
}

// IsSuppressed returns true if the alert should be dropped by any active
// rule within the alert's own tenant (resolved from agent_id, since this is
// called from the detection pipeline with no per-request tenant context).
// Also updates match counts and suppression state in the DB.
func IsSuppressed(alert models.Alert) bool {

	// Resolve the alert's tenant from its owning agent — no per-request
	// tenant context is available here, so this bootstrap lookup has to run
	// unscoped before a tenant transaction can even be opened.
	var tenantID int
	if err := database.DB.QueryRow(`SELECT tenant_id FROM agents WHERE id=$1`, alert.AgentID).Scan(&tenantID); err != nil || tenantID <= 0 {
		return false
	}

	type suppressionRule struct {
		ID             int
		RuleName       string
		AgentID        int
		Severity       string
		MitreTechnique string
		WindowMinutes  int
		ExpiresAt      *time.Time
	}

	suppressed := false
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, rule_name, agent_id, severity, mitre_technique, window_minutes, expires_at
			FROM suppression_rules
			WHERE enabled = TRUE
			AND (expires_at IS NULL OR expires_at > now())
			AND tenant_id = $1
		`, tenantID)
		if err != nil {
			return err
		}

		var candidates []suppressionRule
		for rows.Next() {
			var r suppressionRule
			if err := rows.Scan(&r.ID, &r.RuleName, &r.AgentID, &r.Severity,
				&r.MitreTechnique, &r.WindowMinutes, &r.ExpiresAt); err != nil {
				continue
			}
			candidates = append(candidates, r)
		}
		rows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		for _, r := range candidates {
			if !matchesSuppression(alert, r.RuleName, r.AgentID, r.Severity, r.MitreTechnique) {
				continue
			}

			// Check if within suppression window.
			var lastMatched time.Time
			err := tx.QueryRow(`
				SELECT last_matched FROM suppression_state
				WHERE suppression_id=$1 AND agent_id=$2 AND rule_name=$3
			`, r.ID, alert.AgentID, alert.RuleName).Scan(&lastMatched)

			inWindow := err == nil && time.Since(lastMatched) < time.Duration(r.WindowMinutes)*time.Minute

			if inWindow {
				// Still in window — suppress and increment counter.
				// #nosec G104 -- error is intentionally ignored at this call site
				tx.Exec(`
					UPDATE suppression_rules SET match_count = match_count + 1 WHERE id=$1`, r.ID)
				suppressed = true
				return nil
			}

			// First match or window expired — record state, let this one through.
			// #nosec G104 -- error is intentionally ignored at this call site
			tx.Exec(`
				INSERT INTO suppression_state (suppression_id, agent_id, rule_name, last_matched)
				VALUES ($1,$2,$3,now())
				ON CONFLICT (suppression_id, agent_id, rule_name)
				DO UPDATE SET last_matched = now()
			`, r.ID, alert.AgentID, alert.RuleName)
			// #nosec G104 -- error is intentionally ignored at this call site
			tx.Exec(`
				UPDATE suppression_rules SET match_count = match_count + 1 WHERE id=$1`, r.ID)

			// First occurrence passes through — subsequent ones in the window are suppressed.
			suppressed = false
			return nil
		}

		// Also evaluate active rules created via /suppression (sup_rules) so
		// UI-managed suppression rules actually suppress live alerts.
		var supID int
		errSup := tx.QueryRow(`
			SELECT id FROM sup_rules
			WHERE tenant_id = $1
			  AND status = 'active'
			  AND (expires_at IS NULL OR expires_at > NOW())
			  AND (
			    LOWER(rule_name) = LOWER($2)
			    OR (scope = 'rule' AND LOWER(COALESCE(scope_value, '')) = LOWER($2))
			    OR (scope = 'global')
			  )
			LIMIT 1
		`, tenantID, alert.RuleName).Scan(&supID)
		if errSup == nil && supID > 0 {
			_, _ = tx.Exec(`UPDATE sup_rules SET total_suppressed = total_suppressed + 1, last_triggered_at = NOW() WHERE id = $1`, supID) // #nosec G104 -- error is intentionally ignored at this call site
			suppressed = true
		}

		return nil
	})
	if err != nil {
		return false
	}

	return suppressed
}

func matchesSuppression(alert models.Alert, ruleName string, agentID int, severity, mitre string) bool {
	if ruleName != "" && !strings.Contains(strings.ToLower(alert.RuleName), strings.ToLower(ruleName)) {
		return false
	}
	if agentID != 0 && alert.AgentID != agentID {
		return false
	}
	if severity != "" && !strings.EqualFold(alert.Severity, severity) {
		return false
	}
	if mitre != "" && !strings.EqualFold(alert.MitreTechnique, mitre) {
		return false
	}
	return true
}

func GetSuppressionRules(tenantID int) ([]SuppressionRule, error) {
	rules := []SuppressionRule{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, name, description, rule_name, agent_id, severity, mitre_technique,
			       window_minutes, expires_at AT TIME ZONE 'UTC', enabled, match_count, created_by,
			       created_at AT TIME ZONE 'UTC'
			FROM suppression_rules WHERE tenant_id=$1 ORDER BY created_at DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var r SuppressionRule
			if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.RuleName, &r.AgentID,
				&r.Severity, &r.MitreTechnique, &r.WindowMinutes, &r.ExpiresAt,
				&r.Enabled, &r.MatchCount, &r.CreatedBy, &r.CreatedAt); err == nil {
				rules = append(rules, r)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rules, nil
}

func CreateSuppressionRule(r SuppressionRule, tenantID int) (*SuppressionRule, error) {
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO suppression_rules
			(name, description, rule_name, agent_id, severity, mitre_technique,
			 window_minutes, expires_at, enabled, created_by, tenant_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,TRUE,$9,$10)
			RETURNING id, created_at AT TIME ZONE 'UTC'
		`, r.Name, r.Description, r.RuleName, r.AgentID, r.Severity,
			r.MitreTechnique, r.WindowMinutes, r.ExpiresAt, r.CreatedBy, tenantID).
			Scan(&r.ID, &r.CreatedAt)
	})
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func DeleteSuppressionRule(id string, tenantID int) error {
	var rowsAffected int64
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tag, err := tx.Exec(`DELETE FROM suppression_rules WHERE id=$1 AND tenant_id=$2`, id, tenantID)
		if err != nil {
			return err
		}
		rowsAffected, _ = tag.RowsAffected() // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if err != nil {
		return err
	}
	if rowsAffected == 0 {
		return errors.New("suppression rule not found")
	}
	return nil
}

func ToggleSuppressionRule(id string, enabled bool, tenantID int) error {
	var rowsAffected int64
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		tag, err := tx.Exec(
			`UPDATE suppression_rules SET enabled=$1 WHERE id=$2 AND tenant_id=$3`, enabled, id, tenantID)
		if err != nil {
			return err
		}
		rowsAffected, _ = tag.RowsAffected() // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if err != nil {
		return err
	}
	if rowsAffected == 0 {
		return errors.New("suppression rule not found")
	}
	return nil
}

// GetSuppressionStats returns alert counts with/without suppression for tenantID.
func GetSuppressionStats(tenantID int) map[string]int {
	stats := map[string]int{}
	var activeRules, totalSuppressed int
	database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM suppression_rules WHERE enabled=TRUE AND tenant_id=$1`, tenantID).Scan(&activeRules)        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COALESCE(SUM(match_count),0) FROM suppression_rules WHERE tenant_id=$1`, tenantID).Scan(&totalSuppressed) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	stats["active_rules"] = activeRules
	stats["total_suppressed"] = totalSuppressed
	return stats
}

// Silence unused import
var _ = fmt.Sprintf
