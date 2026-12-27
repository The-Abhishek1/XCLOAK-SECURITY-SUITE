package repositories

import (
	"context"
	"database/sql"
	"time"

	"xcloak-platform/database"
)

const DashboardPreviewLimit = 10

type DashboardRequest struct {
	Range    string
	Duration time.Duration
	Bucket   time.Duration
	Severity string
	Status   string
	Query    string
}

type DashboardSnapshot struct {
	Range            string                 `json:"range"`
	WindowStart      time.Time              `json:"window_start"`
	AsOf             time.Time              `json:"as_of"`
	Queue            DashboardQueue         `json:"queue"`
	AlertCount       int                    `json:"alert_count"`
	AlertTrend       []DashboardTrendPoint  `json:"alert_trend"`
	MatchingAlerts   int                    `json:"matching_alerts"`
	AlertPreview     []DashboardAlert       `json:"alert_preview"`
	IncidentsCreated int                    `json:"incidents_created"`
	RecentIncidents  []DashboardIncident    `json:"recent_incidents"`
	TopTactics       []DashboardCount       `json:"top_tactics"`
	RuleInventory    DashboardRuleInventory `json:"rule_inventory"`
	Feeds            []DashboardFeed        `json:"feeds"`
	FeedCount        int                    `json:"feed_count"`
}

type DashboardQueue struct {
	OpenAlerts       int `json:"open_alerts"`
	OpenCritical     int `json:"open_critical_alerts"`
	SnoozedAlerts    int `json:"snoozed_alerts"`
	ActiveIncidents  int `json:"active_incidents"`
	ActiveCases      int `json:"active_cases"`
	CriticalFindings int `json:"critical_findings"`
}

type DashboardTrendPoint struct {
	StartsAt time.Time `json:"starts_at"`
	Critical int       `json:"critical"`
	High     int       `json:"high"`
	Medium   int       `json:"medium"`
	Low      int       `json:"low"`
	Other    int       `json:"other"`
}

type DashboardAlert struct {
	ID        int       `json:"id"`
	Hostname  string    `json:"hostname"`
	RuleName  string    `json:"rule_name"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"`
	Snoozed   bool      `json:"snoozed"`
	CreatedAt time.Time `json:"created_at"`
}

type DashboardIncident struct {
	ID        int       `json:"id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

type DashboardCount struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

type DashboardRuleInventory struct {
	SigmaEnabled int `json:"sigma_enabled"`
	SigmaTotal   int `json:"sigma_total"`
	YaraEnabled  int `json:"yara_enabled"`
	YaraTotal    int `json:"yara_total"`
}

type DashboardFeed struct {
	ID       int        `json:"id"`
	Name     string     `json:"name"`
	Enabled  bool       `json:"enabled"`
	LastSync *time.Time `json:"last_sync"`
}

// GetDashboardSnapshot takes one tenant-scoped snapshot. Range and preview
// filters are separate so a search cannot change the tenant's queue totals.
func GetDashboardSnapshot(ctx context.Context, tenantID int, request DashboardRequest) (DashboardSnapshot, error) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	result := DashboardSnapshot{
		Range: request.Range, WindowStart: now.Add(-request.Duration), AsOf: now,
		AlertTrend:   make([]DashboardTrendPoint, int(request.Duration/request.Bucket)),
		AlertPreview: []DashboardAlert{}, RecentIncidents: []DashboardIncident{},
		TopTactics: []DashboardCount{}, Feeds: []DashboardFeed{},
	}
	for index := range result.AlertTrend {
		result.AlertTrend[index].StartsAt = result.WindowStart.Add(time.Duration(index) * request.Bucket)
	}

	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY`); err != nil {
			return err
		}
		if err := readDashboardQueue(ctx, tx, tenantID, &result); err != nil {
			return err
		}
		if err := readDashboardTrend(ctx, tx, tenantID, request.Bucket, &result); err != nil {
			return err
		}
		if err := readDashboardPreview(ctx, tx, tenantID, request, &result); err != nil {
			return err
		}
		return readDashboardInventory(ctx, tx, tenantID, &result)
	})
	return result, err
}

func readDashboardQueue(ctx context.Context, tx *sql.Tx, tenantID int, result *DashboardSnapshot) error {
	q := &result.Queue
	return tx.QueryRowContext(ctx, `
		SELECT
		    COUNT(*) FILTER (WHERE COALESCE(status, 'open') = 'open'
		        AND (suppressed_until IS NULL OR suppressed_until <= $2::timestamptz)),
		    COUNT(*) FILTER (WHERE COALESCE(status, 'open') = 'open' AND severity = 'critical'
		        AND (suppressed_until IS NULL OR suppressed_until <= $2::timestamptz)),
		    COUNT(*) FILTER (WHERE COALESCE(status, 'open') = 'open' AND suppressed_until > $2::timestamptz),
		    (SELECT COUNT(*) FROM incidents WHERE tenant_id = $1 AND status IN ('open', 'investigating')),
		    (SELECT COUNT(*) FROM cases WHERE tenant_id = $1 AND status NOT IN ('closed', 'resolved')),
		    (SELECT COUNT(*) FROM vulnerabilities v LEFT JOIN agents a ON a.id = v.agent_id
		     WHERE COALESCE(v.tenant_id, a.tenant_id) = $1
		       AND LOWER(v.severity) = 'critical'
		       AND COALESCE(NULLIF(LOWER(v.patch_status), ''), 'open') NOT IN ('patched', 'closed', 'mitigated', 'false_positive', 'accepted'))
		FROM alerts WHERE tenant_id = $1
	`, tenantID, result.AsOf).Scan(
		&q.OpenAlerts, &q.OpenCritical, &q.SnoozedAlerts, &q.ActiveIncidents, &q.ActiveCases, &q.CriticalFindings,
	)
}

func readDashboardTrend(ctx context.Context, tx *sql.Tx, tenantID int, bucket time.Duration, result *DashboardSnapshot) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT FLOOR(EXTRACT(EPOCH FROM (created_at - ($2::timestamptz AT TIME ZONE 'UTC'))) / $4::integer)::integer,
		       COUNT(*) FILTER (WHERE severity = 'critical'), COUNT(*) FILTER (WHERE severity = 'high'),
		       COUNT(*) FILTER (WHERE severity = 'medium'), COUNT(*) FILTER (WHERE severity = 'low'),
		       COUNT(*) FILTER (WHERE severity IS NULL OR severity NOT IN ('critical', 'high', 'medium', 'low'))
		FROM alerts
		WHERE tenant_id = $1
		  AND created_at >= ($2::timestamptz AT TIME ZONE 'UTC')
		  AND created_at < ($3::timestamptz AT TIME ZONE 'UTC')
		GROUP BY 1
	`, tenantID, result.WindowStart, result.AsOf, int(bucket.Seconds()))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var index int
		var point DashboardTrendPoint
		if err := rows.Scan(&index, &point.Critical, &point.High, &point.Medium, &point.Low, &point.Other); err != nil {
			return err
		}
		if index < 0 || index >= len(result.AlertTrend) {
			continue
		}
		point.StartsAt = result.AlertTrend[index].StartsAt
		result.AlertTrend[index] = point
		result.AlertCount += point.Critical + point.High + point.Medium + point.Low + point.Other
	}
	return rows.Err()
}

func readDashboardPreview(ctx context.Context, tx *sql.Tx, tenantID int, request DashboardRequest, result *DashboardSnapshot) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT a.id, COALESCE(host.hostname, ''), COALESCE(a.rule_name, ''),
		       COALESCE(a.severity, ''), COALESCE(a.status, 'open'),
		       COALESCE(a.status, 'open') = 'open' AND COALESCE(a.suppressed_until > $3::timestamptz, false),
		       a.created_at AT TIME ZONE 'UTC', COUNT(*) OVER ()
		FROM alerts a
		LEFT JOIN agents host ON host.id = a.agent_id AND host.tenant_id = a.tenant_id
		WHERE a.tenant_id = $1
		  AND a.created_at >= ($2::timestamptz AT TIME ZONE 'UTC')
		  AND a.created_at < ($3::timestamptz AT TIME ZONE 'UTC')
		  AND ($4 = '' OR a.severity = $4 OR ($4 = 'other'
		       AND COALESCE(a.severity, '') NOT IN ('critical', 'high', 'medium', 'low')))
		  AND ($5 = '' OR ($5 = 'snoozed' AND COALESCE(a.status, 'open') = 'open' AND a.suppressed_until > $3::timestamptz)
		       OR (COALESCE(a.status, 'open') = $5
		       AND ($5 <> 'open' OR a.suppressed_until IS NULL OR a.suppressed_until <= $3::timestamptz)))
		  AND ($6 = '' OR POSITION(LOWER($6) IN LOWER(COALESCE(host.hostname, ''))) > 0
		       OR POSITION(LOWER($6) IN LOWER(COALESCE(a.rule_name, ''))) > 0
		       OR POSITION(LOWER($6) IN LOWER(COALESCE(a.log_message, ''))) > 0
		       OR POSITION(LOWER($6) IN LOWER(COALESCE(a.mitre_technique, ''))) > 0)
		ORDER BY a.created_at DESC, a.id DESC
		LIMIT $7
	`, tenantID, result.WindowStart, result.AsOf, request.Severity, request.Status, request.Query, DashboardPreviewLimit)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var row DashboardAlert
		if err := rows.Scan(&row.ID, &row.Hostname, &row.RuleName, &row.Severity, &row.Status, &row.Snoozed, &row.CreatedAt, &result.MatchingAlerts); err != nil {
			return err
		}
		result.AlertPreview = append(result.AlertPreview, row)
	}
	return rows.Err()
}

func readDashboardInventory(ctx context.Context, tx *sql.Tx, tenantID int, result *DashboardSnapshot) error {
	recent, err := tx.QueryContext(ctx, `
		SELECT id, COALESCE(title, ''), COALESCE(severity, ''), COALESCE(status, 'open'),
		       created_at AT TIME ZONE 'UTC', COUNT(*) OVER ()
		FROM incidents WHERE tenant_id = $1
		  AND created_at >= ($2::timestamptz AT TIME ZONE 'UTC')
		  AND created_at < ($3::timestamptz AT TIME ZONE 'UTC')
		ORDER BY created_at DESC, id DESC LIMIT 5
	`, tenantID, result.WindowStart, result.AsOf)
	if err != nil {
		return err
	}
	defer recent.Close()
	for recent.Next() {
		var row DashboardIncident
		if err := recent.Scan(&row.ID, &row.Title, &row.Severity, &row.Status, &row.CreatedAt, &result.IncidentsCreated); err != nil {
			return err
		}
		result.RecentIncidents = append(result.RecentIncidents, row)
	}
	if err := recent.Err(); err != nil {
		return err
	}

	tactics, err := tx.QueryContext(ctx, `
		SELECT BTRIM(mitre_tactic), COUNT(*) FROM alerts
		WHERE tenant_id = $1
		  AND created_at >= ($2::timestamptz AT TIME ZONE 'UTC')
		  AND created_at < ($3::timestamptz AT TIME ZONE 'UTC')
		  AND LOWER(BTRIM(mitre_tactic)) NOT IN ('', 'unknown', 'uncategorized')
		GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 8
	`, tenantID, result.WindowStart, result.AsOf)
	if err != nil {
		return err
	}
	defer tactics.Close()
	for tactics.Next() {
		var row DashboardCount
		if err := tactics.Scan(&row.Label, &row.Count); err != nil {
			return err
		}
		result.TopTactics = append(result.TopTactics, row)
	}
	if err := tactics.Err(); err != nil {
		return err
	}

	rules := &result.RuleInventory
	if err := tx.QueryRowContext(ctx, `
		SELECT s.enabled, s.total, y.enabled, y.total
		FROM (SELECT COUNT(*) FILTER (WHERE enabled) AS enabled, COUNT(*) AS total FROM sigma_rules WHERE tenant_id = $1) s,
		     (SELECT COUNT(*) FILTER (WHERE enabled) AS enabled, COUNT(*) AS total FROM yara_rules WHERE tenant_id = $1) y
	`, tenantID).Scan(&rules.SigmaEnabled, &rules.SigmaTotal, &rules.YaraEnabled, &rules.YaraTotal); err != nil {
		return err
	}

	feeds, err := tx.QueryContext(ctx, `
		SELECT id, COALESCE(name, ''), COALESCE(enabled, false), last_sync AT TIME ZONE 'UTC', COUNT(*) OVER ()
		FROM threat_feeds WHERE tenant_id = $1 ORDER BY COALESCE(enabled, false) DESC, name, id LIMIT 8
	`, tenantID)
	if err != nil {
		return err
	}
	defer feeds.Close()
	for feeds.Next() {
		var row DashboardFeed
		if err := feeds.Scan(&row.ID, &row.Name, &row.Enabled, &row.LastSync, &result.FeedCount); err != nil {
			return err
		}
		result.Feeds = append(result.Feeds, row)
	}
	return feeds.Err()
}
