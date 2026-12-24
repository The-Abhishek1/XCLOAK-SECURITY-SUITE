package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// TimelineFilter holds optional query filters for timeline endpoints.
type TimelineFilter struct {
	EventTypes []string
	Severity   string
	AgentID    int
	Search     string
	Hostname   string
	From       time.Time
	To         time.Time
	Limit      int
	Offset     int
}

// timelineUnionSQL is the UNION ALL pulling from all event sources for a tenant.
// $1 = tenantID.  All other filter params are appended by GetTenantTimeline.
//
// Legacy sources store UTC without an offset. Normalize those values before
// unioning them with time zone-aware telemetry.
const timelineUnionSQL = `
SELECT id, agent_id, event_type, message, severity, created_at,
       hostname, username, process_name, mitre_technique, mitre_name, source, details_json
FROM (
    -- Alerts (detection engine)
    SELECT a.id, COALESCE(a.agent_id,0) AS agent_id,
           'alert'            AS event_type,
           COALESCE(a.rule_name,'')  AS message,
           COALESCE(a.severity,'')   AS severity,
           a.created_at AT TIME ZONE 'UTC' AS created_at,
           COALESCE(ag.hostname,'')      AS hostname,
           ''                            AS username,
           ''                            AS process_name,
           COALESCE(a.mitre_technique,'') AS mitre_technique,
           COALESCE(a.mitre_name,'')      AS mitre_name,
           'detection_engine'             AS source,
           json_build_object(
               'log_message', a.log_message,
               'mitre_tactic', a.mitre_tactic,
               'status', a.status,
               'fingerprint', a.fingerprint
           )::text AS details_json
    FROM alerts a
    LEFT JOIN agents ag ON ag.id = a.agent_id AND ag.tenant_id = a.tenant_id
    WHERE a.tenant_id = $1

    UNION ALL

    -- Incidents
    SELECT inc.id, COALESCE(inc.agent_id,0) AS agent_id,
           'incident' AS event_type,
           COALESCE(inc.title,'')    AS message,
           COALESCE(inc.severity,'') AS severity,
           inc.created_at AT TIME ZONE 'UTC',
           COALESCE(ag.hostname,'') AS hostname,
           '' AS username, '' AS process_name,
           '' AS mitre_technique, '' AS mitre_name,
           'incident_engine' AS source,
           json_build_object('status', inc.status)::text AS details_json
    FROM incidents inc
    LEFT JOIN agents ag ON ag.id = inc.agent_id AND ag.tenant_id = inc.tenant_id
    WHERE inc.tenant_id = $1

    UNION ALL

    -- Playbook executions (SOAR response)
    SELECT pe.id, pe.agent_id,
           'playbook_action' AS event_type,
           CASE WHEN COALESCE(pe.alert_rule,'') <> ''
                THEN pe.alert_rule || ' → ' || COALESCE(pe.action_type,'')
                ELSE COALESCE(pe.action_type,'')
           END AS message,
           '' AS severity,
           pe.created_at AT TIME ZONE 'UTC',
           COALESCE(ag.hostname,'') AS hostname,
           '' AS username, '' AS process_name,
           '' AS mitre_technique, '' AS mitre_name,
           'playbook_engine' AS source,
           json_build_object('action_type', pe.action_type, 'alert_rule', pe.alert_rule)::text AS details_json
    FROM playbook_executions pe
    JOIN agents ag ON ag.id = pe.agent_id AND ag.tenant_id = pe.tenant_id
    WHERE pe.tenant_id = $1

    UNION ALL

    -- Process / audit events (EDR agent telemetry)
    SELECT ae.id, ae.agent_id,
           'process' AS event_type,
           COALESCE(ae.comm,'') || CASE WHEN COALESCE(ae.cmdline,'') <> '' THEN ': ' || ae.cmdline ELSE '' END AS message,
           CASE WHEN COALESCE(ae.threat_tag,'') <> '' THEN 'high' ELSE 'info' END AS severity,
           ae.created_at,
           COALESCE(ag.hostname,'') AS hostname,
           COALESCE(ae.username,'') AS username,
           COALESCE(ae.comm,'')     AS process_name,
           '' AS mitre_technique, '' AS mitre_name,
           'edr_agent' AS source,
           json_build_object(
               'exe', ae.exe,
               'cmdline', ae.cmdline,
               'pid', ae.pid,
               'ppid', ae.ppid,
               'uid', ae.uid,
               'threat_tag', ae.threat_tag,
               'username', ae.username
           )::text AS details_json
    FROM audit_events ae
    JOIN agents ag ON ag.id = ae.agent_id AND ag.tenant_id = ae.tenant_id
    WHERE ae.tenant_id = $1

    UNION ALL

    -- File integrity (FIM) events
    SELECT fa.id, fa.agent_id,
           'file' AS event_type,
           concat_ws(': ', NULLIF(fa.change_type, ''), NULLIF(fa.file_path, '')) AS message,
           'medium' AS severity,
           fa.created_at,
           COALESCE(ag.hostname,'') AS hostname,
           '' AS username, '' AS process_name,
           '' AS mitre_technique, '' AS mitre_name,
           'fim' AS source,
           json_build_object(
               'file_path', fa.file_path,
               'change_type', fa.change_type,
               'new_hash', fa.new_hash,
               'old_hash', fa.old_hash,
               'new_mode', fa.new_mode,
               'old_mode', fa.old_mode
           )::text AS details_json
    FROM fim_alerts fa
    JOIN agents ag ON ag.id = fa.agent_id AND ag.tenant_id = fa.tenant_id
    WHERE fa.tenant_id = $1

    UNION ALL

    -- Network connection events
    SELECT ce.id, ce.agent_id,
           'network' AS event_type,
           concat_ws(' ', NULLIF(ce.comm, ''), NULLIF(ce.protocol, ''), '→', NULLIF(ce.remote_address, '')) AS message,
           'info' AS severity,
           ce.created_at,
           COALESCE(ag.hostname,'') AS hostname,
           '' AS username,
           COALESCE(ce.comm,'') AS process_name,
           '' AS mitre_technique, '' AS mitre_name,
           'edr_agent' AS source,
           json_build_object(
               'protocol', ce.protocol,
               'local_address', ce.local_address,
               'remote_address', ce.remote_address,
               'state', ce.state,
               'pid', ce.pid,
               'comm', ce.comm
           )::text AS details_json
    FROM network_connect_events ce
    JOIN agents ag ON ag.id = ce.agent_id AND ag.tenant_id = ce.tenant_id
    WHERE ce.tenant_id = $1
) t
`

func scanRows(rows *sql.Rows) ([]models.TimelineEvent, error) {
	defer rows.Close()
	out := []models.TimelineEvent{}
	for rows.Next() {
		var e models.TimelineEvent
		var detailsJSON string
		if err := rows.Scan(
			&e.ID, &e.AgentID, &e.EventType, &e.Message, &e.Severity, &e.CreatedAt,
			&e.Hostname, &e.Username, &e.ProcessName,
			&e.MitreTechnique, &e.MitreName, &e.Source, &detailsJSON,
		); err != nil {
			return nil, err
		}
		e.CreatedAt = e.CreatedAt.UTC()
		if detailsJSON != "" && detailsJSON != "{}" {
			e.Details = json.RawMessage(detailsJSON)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetTenantTimeline returns filtered timeline events across all agents for a tenant.
func GetTenantTimeline(ctx context.Context, tenantID int, f TimelineFilter) ([]models.TimelineEvent, error) {
	if f.Limit <= 0 {
		f.Limit = 200
	}
	if f.Limit > 2000 {
		f.Limit = 2000
	}

	args := []any{tenantID}
	where := []string{"created_at IS NOT NULL"}
	n := 2

	if len(f.EventTypes) > 0 {
		placeholders := make([]string, len(f.EventTypes))
		for i, et := range f.EventTypes {
			args = append(args, et)
			placeholders[i] = fmt.Sprintf("$%d", n)
			n++
		}
		where = append(where, "event_type IN ("+strings.Join(placeholders, ",")+")")
	}

	if f.Severity != "" {
		args = append(args, f.Severity)
		where = append(where, fmt.Sprintf("LOWER(severity) = LOWER($%d)", n))
		n++
	}

	if f.AgentID > 0 {
		args = append(args, f.AgentID)
		where = append(where, fmt.Sprintf("agent_id = $%d", n))
		n++
	}

	if !f.From.IsZero() {
		args = append(args, f.From)
		where = append(where, fmt.Sprintf("created_at >= $%d", n))
		n++
	}

	if !f.To.IsZero() {
		args = append(args, f.To)
		where = append(where, fmt.Sprintf("created_at <= $%d", n))
		n++
	}

	if f.Hostname != "" {
		args = append(args, f.Hostname)
		where = append(where, fmt.Sprintf("LOWER(hostname) = LOWER($%d)", n))
		n++
	}
	if f.Search != "" {
		args = append(args, literalLogSearchPattern(f.Search))
		where = append(where, fmt.Sprintf(
			"(message ILIKE $%[1]d ESCAPE chr(92) OR hostname ILIKE $%[1]d ESCAPE chr(92) OR username ILIKE $%[1]d ESCAPE chr(92) OR process_name ILIKE $%[1]d ESCAPE chr(92))", n,
		))
		n++
	}

	q := timelineUnionSQL + " WHERE " + strings.Join(where, " AND ") // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
	args = append(args, f.Limit, f.Offset)
	q += fmt.Sprintf(" ORDER BY created_at DESC, event_type, id DESC LIMIT $%d OFFSET $%d", n, n+1)

	var events []models.TimelineEvent
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		events, err = scanRows(rows)
		return err
	})
	return events, err
}

// GetTenantTimelineStats returns organization-wide event counts for the past seven days.
func GetTenantTimelineStats(ctx context.Context, tenantID int) (map[string]int, error) {
	q := `SELECT event_type, COUNT(*) FROM (` + timelineUnionSQL +
		`) s WHERE created_at >= NOW() - INTERVAL '7 days' GROUP BY event_type`

	counts := map[string]int{}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, q, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var eventType string
			var count int
			if err := rows.Scan(&eventType, &count); err != nil {
				return err
			}
			counts[eventType] = count
		}
		return rows.Err()
	})
	return counts, err
}
