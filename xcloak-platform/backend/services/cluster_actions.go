package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"xcloak-platform/database"
)

var ErrClusterConflict = errors.New("cluster action conflicts with its current state")

// The scheduler and operator actions serialize writes for a single tenant.
func withClusterWrite(ctx context.Context, tenantID int, action func(*sql.Tx) error) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(584117, $1)", tenantID); err != nil {
			return err
		}
		return action(tx)
	})
}

type clusterState struct {
	status      string
	mergeTarget int
	incident    int
}

func loadClusterState(ctx context.Context, tx *sql.Tx, tenantID, id int) (clusterState, error) {
	var state clusterState
	err := tx.QueryRowContext(ctx, `
		SELECT status, COALESCE(merged_into_id, 0), COALESCE(auto_incident_id, 0)
		FROM alert_clusters WHERE tenant_id = $1 AND id = $2`, tenantID, id).
		Scan(&state.status, &state.mergeTarget, &state.incident)
	return state, err
}

func SetClusterStatus(ctx context.Context, tenantID, id int, status string) error {
	return withClusterWrite(ctx, tenantID, func(tx *sql.Tx) error {
		state, err := loadClusterState(ctx, tx, tenantID, id)
		if err != nil {
			return err
		}
		if state.status == "merged" {
			return fmt.Errorf("%w: a merged cluster cannot change status", ErrClusterConflict)
		}
		if state.status == status {
			return nil
		}
		if status == "suppressed" && state.status != "open" {
			return fmt.Errorf("%w: only an open cluster can be suppressed", ErrClusterConflict)
		}
		if status == "open" && state.status != "closed" && state.status != "suppressed" {
			return fmt.Errorf("%w: only a closed or suppressed cluster can be reopened", ErrClusterConflict)
		}
		_, err = tx.ExecContext(ctx, `UPDATE alert_clusters SET status = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, id, status)
		return err
	})
}

func PromoteCluster(ctx context.Context, tenantID, id int) (int, error) {
	var incidentID int
	err := withClusterWrite(ctx, tenantID, func(tx *sql.Tx) error {
		var err error
		incidentID, err = promoteCluster(ctx, tx, tenantID, id, false)
		return err
	})
	return incidentID, err
}

func promoteCluster(ctx context.Context, tx *sql.Tx, tenantID, id int, automatic bool) (int, error) {
	state, err := loadClusterState(ctx, tx, tenantID, id)
	if err != nil {
		return 0, err
	}
	if state.status == "merged" || state.status == "suppressed" || state.status == "closed" {
		return 0, fmt.Errorf("%w: open the cluster before promoting it", ErrClusterConflict)
	}
	if state.incident != 0 {
		return state.incident, nil
	}

	var rule, technique, severity string
	var count int
	err = tx.QueryRowContext(ctx, `
		SELECT COALESCE(ac.rule_name,''), COALESCE(ac.mitre_technique,''),
		       COUNT(a.id),
		       COALESCE((ARRAY_AGG(a.severity ORDER BY
		           CASE a.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END)
		           FILTER (WHERE a.id IS NOT NULL))[1], 'low')
		FROM alert_clusters ac
		LEFT JOIN alert_cluster_members m ON m.cluster_id = ac.id
		LEFT JOIN alerts a ON a.id = m.alert_id AND a.tenant_id = ac.tenant_id
		WHERE ac.tenant_id = $1 AND ac.id = $2 GROUP BY ac.id`, tenantID, id).
		Scan(&rule, &technique, &count, &severity)
	if err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, fmt.Errorf("%w: this cluster has no member alerts", ErrClusterConflict)
	}
	if automatic && count < 3 {
		return 0, nil
	}
	if technique != "" {
		rule = fmt.Sprintf("%s (%s)", rule, technique)
	}
	title := fmt.Sprintf("[Cluster] %s × %d alerts", rule, count)
	var incidentID int
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO incidents (tenant_id, title, severity, status)
		VALUES ($1, $2, $3, 'open') RETURNING id`, tenantID, title, severity).Scan(&incidentID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE alert_clusters SET auto_incident_id = $3, status = 'promoted'
		WHERE tenant_id = $1 AND id = $2`, tenantID, id, incidentID); err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO incident_events (tenant_id, incident_id, event_type, details)
		VALUES ($1, $2, 'cluster_promoted', $3)`, tenantID, incidentID,
		fmt.Sprintf("Promoted from alert cluster #%d with %d member alerts", id, count))
	return incidentID, err
}

func MergeClusters(ctx context.Context, tenantID, sourceID, targetID int) error {
	if sourceID == targetID {
		return fmt.Errorf("%w: choose a different target cluster", ErrClusterConflict)
	}
	return withClusterWrite(ctx, tenantID, func(tx *sql.Tx) error {
		source, err := loadClusterState(ctx, tx, tenantID, sourceID)
		if err != nil {
			return err
		}
		target, err := loadClusterState(ctx, tx, tenantID, targetID)
		if err != nil {
			return err
		}
		if source.mergeTarget == targetID && target.status != "merged" {
			return nil
		}
		if source.status == "merged" || target.status == "merged" {
			return fmt.Errorf("%w: select a cluster that has not been merged", ErrClusterConflict)
		}
		if source.incident > 0 && target.incident > 0 && source.incident != target.incident {
			return fmt.Errorf("%w: the clusters link to different incidents", ErrClusterConflict)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO alert_cluster_members (cluster_id, alert_id)
			SELECT $3, m.alert_id FROM alert_cluster_members m
			JOIN alerts a ON a.id = m.alert_id AND a.tenant_id = $1
			WHERE m.cluster_id = $2 ON CONFLICT DO NOTHING`, tenantID, sourceID, targetID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM alert_cluster_members WHERE cluster_id = $1`, sourceID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE alert_clusters SET
			    merged_into_id = $3, status = 'merged', alert_count = 0
			WHERE tenant_id = $1 AND id = $2`, tenantID, sourceID, targetID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE alert_clusters SET merged_into_id = $3
			WHERE tenant_id = $1 AND merged_into_id = $2`, tenantID, sourceID, targetID); err != nil {
			return err
		}
		if source.incident > 0 && target.incident == 0 {
			if _, err := tx.ExecContext(ctx, `
				UPDATE alert_clusters SET auto_incident_id = $3,
				    status = CASE WHEN status = 'open' THEN 'promoted' ELSE status END
				WHERE tenant_id = $1 AND id = $2`, tenantID, targetID, source.incident); err != nil {
				return err
			}
		}
		return refreshClusterMembers(ctx, tx, tenantID, targetID)
	})
}

func refreshClusterMembers(ctx context.Context, tx *sql.Tx, tenantID, id int) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE alert_clusters ac SET alert_count = member.count,
		    first_seen = COALESCE(member.first_seen, ac.first_seen),
		    last_seen = COALESCE(member.last_seen, ac.last_seen)
		FROM (
		    SELECT COUNT(a.id)::int AS count, MIN(a.created_at) AT TIME ZONE 'UTC' AS first_seen, MAX(a.created_at) AT TIME ZONE 'UTC' AS last_seen
		    FROM alert_cluster_members m JOIN alerts a ON a.id = m.alert_id
		    WHERE m.cluster_id = $2 AND a.tenant_id = $1
		) member
		WHERE ac.tenant_id = $1 AND ac.id = $2`, tenantID, id)
	return err
}
