package services

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"

	"github.com/lib/pq"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

type ClusterRun struct {
	Updated  int `json:"updated"`
	Promoted int `json:"promoted"`
}

// ClusterAlerts groups recent unresolved alerts and reconciles stored membership.
func ClusterAlerts(ctx context.Context, tenantID int) (ClusterRun, error) {
	type group struct {
		technique string
		rule      string
		ids       []int
	}
	var run ClusterRun
	err := withClusterWrite(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT id, COALESCE(rule_name,''), COALESCE(mitre_technique,''), COALESCE(agent_id,0)
			FROM alerts WHERE tenant_id = $1 AND created_at > NOW()-INTERVAL '24 hours'
			  AND status NOT IN ('resolved','false_positive')
			ORDER BY created_at, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		groups := map[string]*group{}
		for rows.Next() {
			var id, agent int
			var rule, technique string
			if err := rows.Scan(&id, &rule, &technique, &agent); err != nil {
				return err
			}
			key := clusterKey(technique, rule, agent)
			if groups[key] == nil {
				groups[key] = &group{technique: technique, rule: rule}
			}
			groups[key].ids = append(groups[key].ids, id)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}

		touched := map[int]bool{}
		for key, group := range groups {
			if len(group.ids) >= 2 {
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO alert_clusters (tenant_id, cluster_key, mitre_technique, rule_name)
					VALUES ($1,$2,$3,$4) ON CONFLICT (tenant_id, cluster_key) DO NOTHING`,
					tenantID, key, group.technique, group.rule); err != nil {
					return err
				}
			}
			var target int
			err := tx.QueryRowContext(ctx, `
				SELECT COALESCE(merged_into_id,id) FROM alert_clusters
				WHERE tenant_id=$1 AND cluster_key=$2 AND (status <> 'merged' OR merged_into_id IS NOT NULL)`,
				tenantID, key).Scan(&target)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO alert_cluster_members (cluster_id, alert_id)
				SELECT ac.id, a.id FROM alert_clusters ac
				JOIN alerts a ON a.tenant_id=ac.tenant_id
				WHERE ac.tenant_id=$1 AND ac.id=$2 AND a.id = ANY($3)
				ON CONFLICT DO NOTHING`, tenantID, target, pq.Array(group.ids)); err != nil {
				return err
			}
			touched[target] = true
		}
		for id := range touched {
			if err := refreshClusterMembers(ctx, tx, tenantID, id); err != nil {
				return err
			}
			state, err := loadClusterState(ctx, tx, tenantID, id)
			if err != nil {
				return err
			}
			if state.status == "open" && state.incident == 0 {
				incident, err := promoteCluster(ctx, tx, tenantID, id, true)
				if err != nil {
					return err
				}
				if incident > 0 {
					run.Promoted++
				}
			}
		}
		run.Updated = len(touched)
		return nil
	})
	return run, err
}

func clusterKey(mitreTech, ruleName string, agentID int) string {
	base := mitreTech
	if base == "" {
		// Normalize rule name: take first 3 words
		words := strings.Fields(ruleName)
		if len(words) > 3 {
			words = words[:3]
		}
		base = strings.Join(words, "_")
	}
	return fmt.Sprintf("%s:agent_%d", base, agentID)
}

// GetAlertClusters returns clusters for a tenant, most active first.
func GetAlertClusters(tenantID, limit int) ([]models.AlertCluster, error) {
	out := []models.AlertCluster{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT ac.id, ac.tenant_id, ac.cluster_key, COALESCE(ac.mitre_technique,''), COALESCE(ac.rule_name,''),
			       ac.alert_count, ac.first_seen, ac.last_seen, ac.auto_incident_id, ac.status
			FROM alert_clusters ac
			WHERE ac.tenant_id=$1
			ORDER BY ac.last_seen DESC LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c models.AlertCluster
			if err := rows.Scan(&c.ID, &c.TenantID, &c.ClusterKey, &c.MitreTechnique, &c.RuleName,
				&c.AlertCount, &c.FirstSeen, &c.LastSeen, &c.AutoIncidentID, &c.Status); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// StartClusterScheduler runs alert clustering every 15 min.
func StartClusterScheduler() {
	go func() {
		time.Sleep(2 * time.Minute) // initial quiet period
		for {
			tenantIDs, err := repositories.GetActiveTenantIDs()
			if err != nil {
				log.Printf("[Cluster] failed to list active tenants: %v", err)
			} else {
				for _, tid := range tenantIDs {
					if _, err := ClusterAlerts(context.Background(), tid); err != nil {
						log.Printf("[Cluster] tenant %d: %v", tid, err)
					}
				}
			}
			time.Sleep(15 * time.Minute)
		}
	}()
}
