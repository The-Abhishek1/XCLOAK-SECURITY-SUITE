package services

import (
	"context"
	"database/sql"
	"sort"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

const (
	agentDelayedAfter   = 2 * time.Minute
	androidDelayedAfter = 6 * time.Minute
	agentOfflineAfter   = 8 * time.Minute
	fleetAttentionLimit = 20
)

type FleetHealth struct {
	AsOf              time.Time       `json:"as_of"`
	Total             int             `json:"total"`
	Current           int             `json:"current"`
	Delayed           int             `json:"delayed"`
	Offline           int             `json:"offline"`
	LowStorage        int             `json:"low_storage"`
	LowBattery        int             `json:"low_battery"`
	AttentionCount    int             `json:"attention_count"`
	Attention         []FleetEndpoint `json:"attention"`
	Versions          []FleetVersion  `json:"versions"`
	OtherVersionCount int             `json:"other_version_count"`
}

type FleetEndpoint struct {
	ID       int        `json:"id"`
	Hostname string     `json:"hostname"`
	LastSeen *time.Time `json:"last_seen"`
	Reasons  []string   `json:"reasons"`
}

type FleetVersion struct {
	Version string `json:"version"`
	Count   int    `json:"count"`
}

func AgentHeartbeatState(now, lastSeen time.Time, platform string, rotatedAt *time.Time) string {
	if rotatedAt != nil && lastSeen.Before(*rotatedAt) {
		return "awaiting_reconnect"
	}
	age := now.Sub(lastSeen)
	if lastSeen.IsZero() || age >= agentOfflineAfter {
		return "offline"
	}
	delay := agentDelayedAfter
	if platform == "android" {
		delay = androidDelayedAfter
	}
	if age >= delay {
		return "delayed"
	}
	return "current"
}

// EndpointHeartbeatState combines enrollment access and heartbeat freshness.
func EndpointHeartbeatState(now time.Time, agent models.Agent) string {
	if agent.MDMOffline {
		return "offline"
	}
	return AgentHeartbeatState(now, agent.LastSeen, agent.PlatformCategory, agent.CredentialRotatedAt)
}

// GetFleetHealth reports heartbeat freshness without waiting for the offline
// scheduler. Resource readings are actionable only while a heartbeat is fresh.
func GetFleetHealth(ctx context.Context, tenantID int) (FleetHealth, error) {
	now := time.Now().UTC()
	result := FleetHealth{AsOf: now, Attention: []FleetEndpoint{}, Versions: []FleetVersion{}}
	versions := make(map[string]int)
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT a.id, COALESCE(a.hostname,''), COALESCE(NULLIF(btrim(a.version),''), 'Unknown'),
			       a.last_seen AT TIME ZONE 'UTC', a.storage_free_gb, a.storage_total_gb,
			       a.battery_level, COALESCE(a.battery_charging, false), COALESCE(a.platform_category, ''), a.credential_rotated_at, `+repositories.MDMOfflineSQL+`
			FROM agents a
			WHERE a.tenant_id = $1
			  AND COALESCE(a.machine_id, '') NOT LIKE 'logsource-%'
			  AND NOT EXISTS (SELECT 1 FROM log_sources s WHERE s.tenant_id = a.tenant_id AND s.agent_id = a.id)
			ORDER BY a.last_seen NULLS FIRST, a.id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var agent FleetEndpoint
			var version, platform string
			var free, total sql.NullFloat64
			var battery sql.NullInt64
			var charging, mdmOffline bool
			var rotatedAt *time.Time
			if err := rows.Scan(&agent.ID, &agent.Hostname, &version, &agent.LastSeen, &free, &total, &battery, &charging, &platform, &rotatedAt, &mdmOffline); err != nil {
				return err
			}
			result.Total++
			versions[version]++
			var seen time.Time
			if agent.LastSeen != nil {
				seen = *agent.LastSeen
			}
			state := EndpointHeartbeatState(now, models.Agent{
				LastSeen: seen, PlatformCategory: platform, CredentialRotatedAt: rotatedAt, MDMOffline: mdmOffline,
			})
			switch state {
			case "offline", "awaiting_reconnect":
				result.Offline++
				agent.Reasons = append(agent.Reasons, state)
			case "delayed":
				result.Delayed++
				agent.Reasons = append(agent.Reasons, "delayed")
			default:
				result.Current++
				if free.Valid && total.Valid && free.Float64 >= 0 && total.Float64 > 0 && free.Float64/total.Float64 <= 0.10 {
					result.LowStorage++
					agent.Reasons = append(agent.Reasons, "low_storage")
				}
				if battery.Valid && battery.Int64 >= 0 && battery.Int64 <= 15 && !charging {
					result.LowBattery++
					agent.Reasons = append(agent.Reasons, "low_battery")
				}
			}
			if len(agent.Reasons) > 0 {
				result.AttentionCount++
				if len(result.Attention) < fleetAttentionLimit {
					result.Attention = append(result.Attention, agent)
				}
			}
		}
		return rows.Err()
	})
	if err != nil {
		return FleetHealth{}, err
	}
	for version, count := range versions {
		result.Versions = append(result.Versions, FleetVersion{Version: version, Count: count})
	}
	sort.Slice(result.Versions, func(i, j int) bool {
		if result.Versions[i].Count != result.Versions[j].Count {
			return result.Versions[i].Count > result.Versions[j].Count
		}
		return result.Versions[i].Version < result.Versions[j].Version
	})
	if len(result.Versions) > 10 {
		for _, version := range result.Versions[10:] {
			result.OtherVersionCount += version.Count
		}
		result.Versions = result.Versions[:10]
	}
	return result, nil
}
