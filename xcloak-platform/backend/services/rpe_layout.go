package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"xcloak-platform/database"
)

type RPELayout struct {
	Sections   []string `json:"sections"`
	PeriodDays int      `json:"period_days"`
	Company    string   `json:"company,omitempty"`
	Accent     string   `json:"accent,omitempty"`
}

var rpeSectionTitles = map[string]string{
	"summary": "Executive Summary", "alerts": "Alerts", "incidents": "Incidents",
	"vulnerabilities": "Vulnerabilities", "compliance": "Framework Scores",
}

var rpeDefaultLayout = RPELayout{
	Sections: []string{"summary", "alerts", "incidents", "vulnerabilities", "compliance"}, PeriodDays: 30,
}

func (layout *RPELayout) Validate() error {
	if layout == nil {
		return errors.New("select a report layout")
	}
	switch layout.PeriodDays {
	case 7, 30, 90:
	default:
		return errors.New("select a 7, 30, or 90 day period")
	}
	seen := make(map[string]bool, len(rpeSectionTitles))
	for _, section := range layout.Sections {
		if rpeSectionTitles[section] == "" || seen[section] {
			return errors.New("select supported sections without duplicates")
		}
		seen[section] = true
	}
	if len(seen) == 0 || (len(seen) == 1 && seen["summary"]) {
		return errors.New("select at least one data section")
	}
	layout.Company = strings.TrimSpace(layout.Company)
	if utf8.RuneCountInString(layout.Company) > 120 || strings.ContainsFunc(layout.Company, unicode.IsControl) {
		return errors.New("use a company name up to 120 characters on one line")
	}
	if layout.Accent == "" {
		layout.Accent = "#6366f1"
	} else {
		if len(layout.Accent) != 7 || layout.Accent[0] != '#' ||
			strings.ContainsFunc(layout.Accent[1:], func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", r) }) {
			return errors.New("use a six-digit hex accent color")
		}
	}
	return nil
}

type rpeSection struct {
	Key     string      `json:"key"`
	Title   string      `json:"title"`
	Summary string      `json:"summary,omitempty"`
	Metrics []rpeMetric `json:"metrics,omitempty"`
}

func PreviewRPEReport(ctx context.Context, tid int, title, actor string, layout *RPELayout) (RPEReportSnapshot, error) {
	var snapshot RPEReportSnapshot
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"); err != nil {
			return err
		}
		var err error
		snapshot, err = buildRPESnapshot(ctx, tx, tid, title, actor, time.Now().UTC(), layout)
		return err
	})
	return snapshot, err
}

func buildRPESnapshot(ctx context.Context, tx *sql.Tx, tid int, title, actor string, at time.Time, layout *RPELayout) (RPEReportSnapshot, error) {
	configured := layout != nil
	if !configured {
		layout = &rpeDefaultLayout
	}
	snapshot := RPEReportSnapshot{
		Title: title, GeneratedAt: at, GeneratedBy: actor, Classification: "CONFIDENTIAL",
		Recommendations: []string{}, KeyMetrics: make(map[string]any),
	}
	if configured {
		snapshot.Company, snapshot.Accent, snapshot.PeriodDays = layout.Company, layout.Accent, layout.PeriodDays
	}
	since := at.AddDate(0, 0, -layout.PeriodDays)
	var summary []string
	var sections []rpeSection
	for _, key := range layout.Sections {
		section := rpeSection{Key: key, Title: rpeSectionTitles[key]}
		var err error
		switch key {
		case "alerts":
			var total, critical, high int
			err = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE severity='critical'),count(*) FILTER (WHERE severity='high')
				FROM alerts WHERE tenant_id=$1 AND created_at >= $2 AND created_at <= $3`, tid, since, at).Scan(&total, &critical, &high)
			section.Metrics = []rpeMetric{
				{fmt.Sprintf("total_alerts_%dd", layout.PeriodDays), fmt.Sprintf("Alerts in last %d days", layout.PeriodDays), total},
				{"critical_alerts", fmt.Sprintf("Critical alerts in last %d days", layout.PeriodDays), critical},
				{"high_alerts", fmt.Sprintf("High alerts in last %d days", layout.PeriodDays), high},
			}
			summary = append(summary, fmt.Sprintf("%d alerts in the last %d days (%d critical).", total, layout.PeriodDays, critical))
		case "incidents":
			var open, resolved int
			err = tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status IN ('open','investigating')),
				count(*) FILTER (WHERE status IN ('resolved','closed') AND resolved_at >= $2 AND resolved_at <= $3)
				FROM incidents WHERE tenant_id=$1`, tid, since, at).Scan(&open, &resolved)
			section.Metrics = []rpeMetric{
				{"open_incidents", "Open or investigating incidents", open},
				{fmt.Sprintf("incidents_resolved_%dd", layout.PeriodDays), fmt.Sprintf("Incidents resolved in last %d days", layout.PeriodDays), resolved},
			}
			summary = append(summary, fmt.Sprintf("%d open or investigating incidents.", open))
		case "vulnerabilities":
			var open, critical int
			err = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE severity='critical') FROM vulnerabilities
				WHERE tenant_id=$1 AND patch_status IN ('open','in_progress')`, tid).Scan(&open, &critical)
			section.Metrics = []rpeMetric{
				{"open_vulns", "Open or in-progress vulnerabilities", open},
				{"critical_vulns", "Open or in-progress critical vulnerabilities", critical},
			}
			summary = append(summary, fmt.Sprintf("%d open or in-progress vulnerabilities (%d critical).", open, critical))
		case "compliance":
			var score *float64
			var frameworkTable bool
			err = tx.QueryRowContext(ctx, `SELECT COALESCE(has_table_privilege(to_regclass('public.fce_frameworks'),'SELECT'),false)`).Scan(&frameworkTable)
			if err == nil && frameworkTable {
				err = tx.QueryRowContext(ctx, `SELECT avg(overall_score) FROM fce_frameworks
					WHERE tenant_id=$1 AND is_active IS TRUE AND last_assessment_at IS NOT NULL`, tid).Scan(&score)
			}
			var value any
			if score != nil {
				value = *score
				summary = append(summary, fmt.Sprintf("The average assessed framework score is %.1f%%.", *score))
			} else {
				summary = append(summary, "Framework scores are unavailable.")
			}
			section.Metrics = []rpeMetric{{"avg_compliance_pct", "Average assessed active framework score (%)", value}}
		}
		if err != nil {
			return RPEReportSnapshot{}, err
		}
		for _, metric := range section.Metrics {
			snapshot.KeyMetrics[metric.Key] = metric.Value
		}
		snapshot.Metrics = append(snapshot.Metrics, section.Metrics...)
		sections = append(sections, section)
	}
	for i := range sections {
		if sections[i].Key == "summary" {
			snapshot.Summary = strings.Join(summary, " ")
			sections[i].Summary = snapshot.Summary
		}
	}
	if configured {
		snapshot.Sections = sections
	}
	return snapshot, nil
}
