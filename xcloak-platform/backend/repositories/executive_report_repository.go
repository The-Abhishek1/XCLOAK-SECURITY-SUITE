package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/models"
)

// ReadExecutiveMetrics uses the caller's tenant-scoped report snapshot.
func ReadExecutiveMetrics(ctx context.Context, tx *sql.Tx, tid int) (models.ExecutiveMetrics, error) {
	m := models.ExecutiveMetrics{
		AlertVolume: []models.DailyCount{}, CasesBySeverity: []models.LabelCount{},
		CasesByPhase: []models.LabelCount{}, TopMITRETactics: []models.LabelCount{},
		RiskTrend: []models.DailyScore{},
	}
	var compliant int
	if err := tx.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE status NOT IN ('closed','recovered')),
		count(*) FILTER (WHERE status NOT IN ('closed','recovered') AND severity='critical'),
		count(*) FILTER (WHERE closed_at >= created_at),
		COALESCE(avg(EXTRACT(EPOCH FROM (closed_at - created_at))/3600) FILTER (WHERE closed_at >= created_at),0),
		count(*) FILTER (WHERE closed_at >= created_at AND sla_breach_at IS NOT NULL),
		count(*) FILTER (WHERE closed_at >= created_at AND closed_at <= sla_breach_at)
		FROM cases WHERE tenant_id=$1`, tid).Scan(&m.OpenCases, &m.CriticalCases, &m.ResolutionSamples, &m.MTTRHours, &m.SLASamples, &compliant); err != nil {
		return m, err
	}
	if m.SLASamples > 0 {
		m.SLAComplianceRate = float64(compliant) / float64(m.SLASamples) * 100
	}
	// Measure the interval from the earliest eligible linked alert to case creation once per case.
	if err := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(avg(hours),0) FROM (
		SELECT EXTRACT(EPOCH FROM ((c.created_at AT TIME ZONE 'UTC') - min(a.created_at)))/3600 AS hours
		FROM case_alerts ca JOIN cases c ON c.id=ca.case_id JOIN alerts a ON a.id=ca.alert_id AND a.tenant_id=c.tenant_id
		WHERE c.tenant_id=$1 AND a.created_at <= c.created_at AT TIME ZONE 'UTC' GROUP BY c.id
		) linked`, tid).Scan(&m.TriageSamples, &m.MTTDHours); err != nil {
		return m, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE criticality='critical')
		FROM assets WHERE tenant_id=$1`, tid).Scan(&m.TotalAssets, &m.CriticalAssets); err != nil {
		return m, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agents a WHERE a.tenant_id=$1 AND a.status='online'
		AND COALESCE(a.machine_id,'') NOT LIKE 'logsource-%'
		AND NOT EXISTS (SELECT 1 FROM log_sources s WHERE s.tenant_id=a.tenant_id AND s.agent_id=a.id)`, tid).Scan(&m.OnlineAgents); err != nil {
		return m, err
	}
	for _, dimension := range []struct {
		column string
		target *[]models.LabelCount
	}{{"severity", &m.CasesBySeverity}, {"phase", &m.CasesByPhase}, {"mitre_tactic", &m.TopMITRETactics}} {
		err := readExecutiveRows(ctx, tx, `SELECT `+dimension.column+`,count(*) FROM cases WHERE tenant_id=$1
			AND `+dimension.column+` <> '' GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 8`, tid, func(row *sql.Rows) error {
			var count models.LabelCount
			if err := row.Scan(&count.Label, &count.Count); err != nil {
				return err
			}
			*dimension.target = append(*dimension.target, count)
			return nil
		})
		if err != nil {
			return m, err
		}
	}
	err := readExecutiveRows(ctx, tx, `SELECT to_char(created_at::date,'YYYY-MM-DD'),count(*) FROM alerts
		WHERE tenant_id=$1 AND created_at BETWEEN (now() AT TIME ZONE 'UTC')-interval '30 days' AND now() AT TIME ZONE 'UTC'
		GROUP BY 1 ORDER BY 1`, tid, func(row *sql.Rows) error {
		var count models.DailyCount
		if err := row.Scan(&count.Date, &count.Count); err != nil {
			return err
		}
		m.AlertVolume = append(m.AlertVolume, count)
		m.TotalAlerts += count.Count
		return nil
	})
	if err != nil {
		return m, err
	}
	err = readExecutiveRows(ctx, tx, `SELECT to_char((s.scored_at AT TIME ZONE 'UTC')::date,'YYYY-MM-DD'),avg(s.score)
		FROM agent_anomaly_scores s JOIN agents a ON a.id=s.agent_id AND a.tenant_id=s.tenant_id
		WHERE s.tenant_id=$1 AND s.scored_at BETWEEN now()-interval '30 days' AND now()
		GROUP BY 1 ORDER BY 1`, tid, func(row *sql.Rows) error {
		var score models.DailyScore
		if err := row.Scan(&score.Date, &score.Score); err != nil {
			return err
		}
		m.RiskTrend = append(m.RiskTrend, score)
		return nil
	})
	return m, err
}

func readExecutiveRows(ctx context.Context, tx *sql.Tx, query string, tid int, scan func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, query, tid)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}
