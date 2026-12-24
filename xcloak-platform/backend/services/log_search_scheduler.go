package services

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"xcloak-platform/database"
)

var ErrLogScheduleUnavailable = errors.New("this schedule is paused or uses an unsupported action")

type ScheduledLogSearch struct {
	ID        int        `json:"id"`
	Name      string     `json:"name"`
	Query     string     `json:"query"`
	TimeRange string     `json:"time_range"`
	Schedule  string     `json:"schedule"`
	Action    string     `json:"action"`
	Enabled   bool       `json:"enabled"`
	AgentID   int        `json:"agent_id"`
	LogSource string     `json:"source"`
	CreatedAt time.Time  `json:"created_at"`
	LastRunAt *time.Time `json:"last_run_at"`
	LastTotal *int       `json:"last_total"`
	LastError string     `json:"last_error,omitempty"`
}

const scheduledLogSearchColumns = `id, name, query, time_range, schedule, action, enabled, agent_id, log_source,
	created_at, last_run_at, last_total, last_error`

func scanScheduledLogSearch(row interface{ Scan(...any) error }) (ScheduledLogSearch, error) {
	var s ScheduledLogSearch
	err := row.Scan(&s.ID, &s.Name, &s.Query, &s.TimeRange, &s.Schedule, &s.Action, &s.Enabled,
		&s.AgentID, &s.LogSource, &s.CreatedAt, &s.LastRunAt, &s.LastTotal, &s.LastError)
	return s, err
}

func ListScheduledLogSearches(ctx context.Context, tenant int) ([]ScheduledLogSearch, error) {
	out := []ScheduledLogSearch{}
	err := database.WithTenantTx(ctx, tenant, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+scheduledLogSearchColumns+`
			FROM scheduled_log_searches WHERE tenant_id = $1 ORDER BY id DESC`, tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			s, err := scanScheduledLogSearch(rows)
			if err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

func CreateScheduledLogSearch(ctx context.Context, tenant int, s ScheduledLogSearch) (ScheduledLogSearch, error) {
	err := database.WithTenantTx(ctx, tenant, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx, `
			INSERT INTO scheduled_log_searches (tenant_id, name, query, time_range, schedule, action, agent_id, log_source)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			RETURNING `+scheduledLogSearchColumns,
			tenant, s.Name, s.Query, s.TimeRange, s.Schedule, s.Action, s.AgentID, s.LogSource)
		var err error
		s, err = scanScheduledLogSearch(row)
		return err
	})
	return s, err
}

func DeleteScheduledLogSearch(ctx context.Context, tenant, id int) error {
	return database.WithTenantTx(ctx, tenant, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `DELETE FROM scheduled_log_searches WHERE tenant_id=$1 AND id=$2 RETURNING id`,
			tenant, id).Scan(&id)
	})
}

func RunScheduledLogSearch(ctx context.Context, tenant, id int) (ScheduledLogSearch, error) {
	var s ScheduledLogSearch
	err := database.WithTenantTx(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		s, err = scanScheduledLogSearch(tx.QueryRowContext(ctx, `SELECT `+scheduledLogSearchColumns+`
			FROM scheduled_log_searches WHERE tenant_id=$1 AND id=$2`, tenant, id))
		return err
	})
	if err != nil {
		return s, err
	}
	if !s.Enabled || s.Action != "dashboard" {
		return s, ErrLogScheduleUnavailable
	}

	asOf := time.Now().UTC()
	from, to := LogSearchRange(s.TimeRange, asOf)
	result, searchErr := SearchLogs(LogSearchParams{
		TenantID: tenant, Query: s.Query, AgentID: s.AgentID, LogSource: s.LogSource, From: from, To: to,
		CountOnly: true, Context: ctx,
	})
	var total *int
	outcome := ""
	if searchErr != nil {
		outcome = "Search failed"
		slog.Warn("scheduled log search failed", "tenant_id", tenant, "search_id", id)
	} else {
		total = &result.Total
	}
	err = database.WithTenantTx(ctx, tenant, func(tx *sql.Tx) error {
		var err error
		s, err = scanScheduledLogSearch(tx.QueryRowContext(ctx, `
			UPDATE scheduled_log_searches SET last_run_at = $3, last_total = $4, last_error = $5
			WHERE tenant_id = $1 AND id = $2 AND (last_run_at IS NULL OR last_run_at < $3)
			RETURNING `+scheduledLogSearchColumns, tenant, id, asOf, total, outcome))
		return err
	})
	return s, err
}

func runDueLogSearches() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tenants, err := database.AllActiveTenantIDs()
	if err != nil {
		return
	}
	for _, tenant := range tenants {
		var due []int
		err := database.WithTenantTx(ctx, tenant, func(tx *sql.Tx) error {
			rows, err := tx.QueryContext(ctx, `
				SELECT id FROM scheduled_log_searches
				WHERE tenant_id=$1 AND enabled AND action='dashboard'
				  AND COALESCE(last_run_at, created_at) + CASE schedule WHEN 'hourly' THEN INTERVAL '1 hour'
					WHEN 'daily' THEN INTERVAL '1 day' WHEN 'weekly' THEN INTERVAL '7 days' END <= NOW()
				ORDER BY COALESCE(last_run_at, created_at), id LIMIT 10`, tenant)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id int
				if err := rows.Scan(&id); err != nil {
					return err
				}
				due = append(due, id)
			}
			return rows.Err()
		})
		if err != nil {
			slog.Warn("cannot list due log searches", "tenant_id", tenant)
			continue
		}
		for _, id := range due {
			if ctx.Err() != nil {
				return
			}
			_, _ = RunScheduledLogSearch(ctx, tenant, id) // #nosec G104 -- error is intentionally ignored at this call site
		}
	}
}

func LogSearchRange(name string, now time.Time) (from, to time.Time) {
	to = now.UTC()
	switch name {
	case "5m":
		from = to.Add(-5 * time.Minute)
	case "15m":
		from = to.Add(-15 * time.Minute)
	case "1h":
		from = to.Add(-time.Hour)
	case "6h":
		from = to.Add(-6 * time.Hour)
	case "24h", "":
		from = to.Add(-24 * time.Hour)
	case "7d":
		from = to.AddDate(0, 0, -7)
	case "30d":
		from = to.AddDate(0, 0, -30)
	case "today", "yesterday":
		y, m, d := to.Date()
		from = time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		if name == "yesterday" {
			to = from
			from = from.AddDate(0, 0, -1)
		}
	}
	return from, to
}
