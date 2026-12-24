package repositories

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

var ErrAgentTokenUnchanged = errors.New("agent is unavailable or its credential has changed")

var ErrAgentEnrollmentConflict = errors.New("endpoint identity is unavailable for enrollment")

var ErrInstallTokenRejected = errors.New("invalid, already-used, or expired install token")

// RegisterAgent commits the token claim, agent record, and enrollment receipt together.
func RegisterAgent(ctx context.Context, agent models.Agent, installToken, credential string) (int, error) {
	tx, err := database.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var tokenID, tenantID int
	err = tx.QueryRowContext(ctx, `
		UPDATE agent_install_tokens AS it SET used = true, used_at = NOW()
		WHERE it.token = $1 AND NOT it.used AND (it.expires_at IS NULL OR it.expires_at > NOW())
		  AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = it.tenant_id AND t.is_active)
		RETURNING it.id, it.tenant_id
	`, installToken).Scan(&tokenID, &tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrInstallTokenRejected
	}
	if err != nil {
		return 0, err
	}
	if err := database.SetTenantLocal(ctx, tx, tenantID); err != nil {
		return 0, err
	}
	agent.TenantID = tenantID
	agentID, err := upsertDesktopEnrollment(ctx, tx, agent, credential)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE agent_install_tokens SET used_by_agent_id = $1 WHERE id = $2", agentID, tokenID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (tenant_id, action, details, username)
		VALUES ($1, 'AGENT_REGISTERED', $2, 'system')
	`, tenantID, fmt.Sprintf("agent #%d registered (%s)", agentID, agent.Hostname)); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return agentID, nil
}

// upsertDesktopEnrollment preserves an existing desktop record in the same tenant.
func upsertDesktopEnrollment(ctx context.Context, tx *sql.Tx, agent models.Agent, token string) (int, error) {
	if token == "" || agent.PlatformCategory == "android" || agent.PlatformCategory == "ios" ||
		strings.HasPrefix(agent.MachineID, "logsource-") || strings.HasPrefix(agent.MachineID, "xcloak-mdm:") {
		return 0, ErrAgentEnrollmentConflict
	}
	digest := digestAgentToken(token)
	var id int
	err := tx.QueryRowContext(ctx, `
		INSERT INTO agents
			(machine_id, hostname, os, ip_address, status, token_digest, last_seen, tenant_id, platform_category)
		VALUES ($1, $2, $3, $4, 'online', $5, NOW() AT TIME ZONE 'UTC', $6, $7)
		ON CONFLICT (machine_id) DO NOTHING
		RETURNING id
	`, agent.MachineID, agent.Hostname, agent.OS, agent.IPAddress, digest, agent.TenantID, agent.PlatformCategory).Scan(&id)
	if !errors.Is(err, sql.ErrNoRows) {
		return id, err
	}

	// A conflicting machine ID can belong to a row hidden by tenant policies.
	// A scoped UPDATE handles that case without triggering the UPSERT policy check.
	err = tx.QueryRowContext(ctx, `
		UPDATE agents AS a SET hostname=$2, os=$3, ip_address=$4, token_digest=$5,
			platform_category=$7, credential_rotated_at=clock_timestamp()
		WHERE a.machine_id=$1 AND a.tenant_id=$6
		  AND NOT (
			COALESCE(a.platform_category IN ('android', 'ios'), false)
			OR COALESCE(lower(btrim(a.os)) IN ('android', 'ios'), false)
			OR EXISTS (SELECT 1 FROM mdm_devices d WHERE d.agent_id=a.id AND d.tenant_id=a.tenant_id)
		  )
		RETURNING a.id
	`, agent.MachineID, agent.Hostname, agent.OS, agent.IPAddress, digest, agent.TenantID, agent.PlatformCategory).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrAgentEnrollmentConflict
	}
	return id, err
}

func digestAgentToken(token string) []byte {
	if token == "" {
		return nil
	}
	digest := sha256.Sum256([]byte(token))
	return digest[:]
}

// RotateAgentToken swaps the credential and records the event in one tenant transaction.
// A self-service request must still present the current credential at the time of the update.
func RotateAgentToken(ctx context.Context, agentID, tenantID int, token string, expectedDigest []byte, actor string) (time.Time, error) {
	var rotatedAt time.Time
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var updatedID int
		err := tx.QueryRowContext(ctx, `
			UPDATE agents AS a SET token_digest=$1, credential_rotated_at=clock_timestamp()
			WHERE a.id=$2 AND a.tenant_id=$3 AND a.token_digest IS NOT NULL
			  AND ($4::bytea IS NULL OR a.token_digest=$4)
			  AND NOT EXISTS (
				SELECT 1 FROM mdm_devices d
				WHERE d.tenant_id=a.tenant_id AND d.agent_id=a.id AND d.status IN ('blocked','unenrolled')
			  )
			  AND EXISTS (SELECT 1 FROM tenants t WHERE t.id=a.tenant_id AND t.is_active)
			RETURNING a.id, a.credential_rotated_at
		`, digestAgentToken(token), agentID, tenantID, expectedDigest).Scan(&updatedID, &rotatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAgentTokenUnchanged
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO audit_logs (tenant_id, action, details, username)
			VALUES ($1, 'AGENT_TOKEN_ROTATED', $2, left($3, 100))
		`, tenantID, fmt.Sprintf("token rotated for agent #%d", updatedID), actor)
		return err
	})
	return rotatedAt, err
}

// GetAgentByToken looks up an agent by its bearer token — before its tenant
// is known, same problem as the user-login lookup. Routed through the
// auth_find_agent_by_digest() SECURITY DEFINER function rather than a plain
// SELECT against the RLS-protected agents table, which would return zero
// rows for every single agent request (this is what RequireAgentAuth calls
// on every agent-facing endpoint, so a plain query here means the entire
// fleet can never authenticate at all).
func GetAgentByToken(token string) (*models.Agent, error) {

	var agent models.Agent
	agent.CredentialDigest = digestAgentToken(token)

	err := database.DB.QueryRow(`
		SELECT id, machine_id, hostname, os, ip_address, status, last_seen, created_at, tenant_id, device_blocked
		FROM auth_find_agent_by_digest($1)
	`, agent.CredentialDigest).Scan(
		&agent.ID,
		&agent.MachineID,
		&agent.Hostname,
		&agent.OS,
		&agent.IPAddress,
		&agent.Status,
		&agent.LastSeen,
		&agent.CreatedAt,
		&agent.TenantID,
		&agent.DeviceBlocked,
	)

	if err != nil {
		return nil, err
	}

	return &agent, nil
}

// MDMOfflineSQL uses the outer agent alias a and keeps the last recorded heartbeat intact.
const MDMOfflineSQL = `EXISTS (
	SELECT 1 FROM mdm_devices d
	WHERE d.tenant_id=a.tenant_id AND d.agent_id=a.id
	  AND (d.status IN ('blocked','unenrolled') OR a.status='offline')
)`

const agentMetricsCols = `
	version, uptime_seconds, mem_alloc_mb, goroutines, platform_category,
	load_avg_1m, load_avg_5m, load_avg_15m, logged_in_users, open_fds,
	battery_level, battery_charging, network_type,
	is_rooted, developer_mode, storage_free_gb, storage_total_gb,
	vpn_active, security_patch, credential_rotated_at, ` + MDMOfflineSQL

const agentIdentityCols = `id, machine_id, COALESCE(hostname,''),
	COALESCE(os,''), COALESCE(ip_address,''), COALESCE(status,''),
	COALESCE(last_seen, TIMESTAMP 'epoch') AT TIME ZONE 'UTC',
	COALESCE(created_at, TIMESTAMP 'epoch'), tenant_id, `

// GetAgents returns agents belonging to tenantID only, enriched with snooze-aware
// open alert counts and latest risk scores.
func GetAgents(tenantID int) ([]models.Agent, error) {
	agents, err := queryAgents(tenantID, `
		SELECT `+agentIdentityCols+
		agentMetricsCols+`
		FROM agents a
		WHERE tenant_id = $1
		ORDER BY id
	`, tenantID)
	if err != nil {
		return nil, err
	}
	enrichAgentCounts(tenantID, agents)
	return agents, nil
}

func GetEnrolledAgents(tenantID int, platform string) ([]models.Agent, error) {
	agents, err := queryAgents(tenantID, `
		SELECT `+agentIdentityCols+agentMetricsCols+`
		FROM agents a
		WHERE a.tenant_id = $1 AND ($2 = '' OR a.platform_category = $2)
		  AND COALESCE(a.machine_id, '') NOT LIKE 'logsource-%'
		  AND NOT EXISTS (SELECT 1 FROM log_sources s WHERE s.tenant_id = a.tenant_id AND s.agent_id = a.id)
		ORDER BY id
	`, tenantID, platform)
	if err != nil {
		return nil, err
	}
	enrichAgentCounts(tenantID, agents)
	return agents, nil
}

// GetAgentsByPlatform returns agents filtered by platform_category, enriched with
// snooze-aware open alert counts and latest risk scores.
func GetAgentsByPlatform(tenantID int, platform string) ([]models.Agent, error) {
	agents, err := queryAgents(tenantID, `
		SELECT `+agentIdentityCols+
		agentMetricsCols+`
		FROM agents a
		WHERE tenant_id = $1 AND platform_category = $2
		ORDER BY id
	`, tenantID, platform)
	if err != nil {
		return nil, err
	}
	enrichAgentCounts(tenantID, agents)
	return agents, nil
}

// enrichAgentCounts populates OpenAlertCount and RiskScore on each agent using
// two batch queries — avoids N per-agent round-trips on the list endpoint.
func enrichAgentCounts(tenantID int, agents []models.Agent) {
	if len(agents) == 0 {
		return
	}

	database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// Open non-snoozed alert counts
		alertRows, err := tx.Query(`
			SELECT agent_id, COUNT(*) FROM alerts
			WHERE tenant_id = $1 AND agent_id IS NOT NULL AND COALESCE(status, 'open') = 'open'
			  AND (suppressed_until IS NULL OR suppressed_until <= NOW())
			GROUP BY agent_id
		`, tenantID)
		if err == nil {
			counts := map[int]int{}
			for alertRows.Next() {
				var id, cnt int
				alertRows.Scan(&id, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
				counts[id] = cnt
			}
			alertRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
			for i := range agents {
				agents[i].OpenAlertCount = counts[agents[i].ID]
			}
		}

		// Latest risk scores from asset_risk_scores
		riskRows, err := tx.Query(`
			SELECT s.agent_id, s.risk_score
			FROM asset_risk_scores s
			JOIN agents a ON a.id = s.agent_id
			WHERE a.tenant_id = $1
		`, tenantID)
		if err == nil {
			scores := map[int]int{}
			for riskRows.Next() {
				var id, score int
				riskRows.Scan(&id, &score) // #nosec G104 -- error is intentionally ignored at this call site
				scores[id] = score
			}
			riskRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
			for i := range agents {
				if score, ok := scores[agents[i].ID]; ok {
					agents[i].RiskScore = &score
				}
			}
		}

		// Present the most recent isolation request independently of network state.
		isoRows, err := tx.Query(`
			SELECT DISTINCT ON (agent_id) agent_id, task_type, `+isolationTaskStatusSQL+`
			FROM agent_tasks
			WHERE tenant_id = $1 AND task_type IN ('isolate_host', 'de_isolate')
			ORDER BY agent_id, created_at DESC NULLS LAST, id DESC
		`, tenantID)
		if err == nil {
			type isolationRequest struct{ action, status string }
			latest := map[int]isolationRequest{}
			for isoRows.Next() {
				var id int
				var request isolationRequest
				if isoRows.Scan(&id, &request.action, &request.status) == nil {
					latest[id] = request
				}
			}
			isoRows.Close() // #nosec G104 -- error is intentionally ignored at this call site
			for i := range agents {
				request := latest[agents[i].ID]
				agents[i].IsolationAction = request.action
				agents[i].IsolationTaskStatus = request.status
			}
		}
		return nil
	})
}

// GetAllAgents returns every agent across every tenant. For internal background
// jobs that operate fleet-wide — not for user-facing API responses. Iterates
// tenants explicitly (RLS rejects a genuinely unscoped read as zero rows).
func GetAllAgents() ([]models.Agent, error) {
	tenantIDs, err := database.AllActiveTenantIDs()
	if err != nil {
		return nil, err
	}
	var all []models.Agent
	for _, tid := range tenantIDs {
		agents, err := queryAgents(tid, `
			SELECT `+agentIdentityCols+
			agentMetricsCols+`
			FROM agents a
			WHERE tenant_id = $1
			ORDER BY id
		`, tid)
		if err != nil {
			continue
		}
		all = append(all, agents...)
	}
	return all, nil
}

func scanAgentMetrics(agent *models.Agent, rows interface {
	Scan(...any) error
}, extra ...any) error {
	columns := []any{
		&agent.ID,
		&agent.MachineID,
		&agent.Hostname,
		&agent.OS,
		&agent.IPAddress,
		&agent.Status,
		&agent.LastSeen,
		&agent.CreatedAt,
		&agent.TenantID,
		&agent.Version,
		&agent.UptimeSeconds,
		&agent.MemAllocMB,
		&agent.Goroutines,
		&agent.PlatformCategory,
		&agent.LoadAvg1m,
		&agent.LoadAvg5m,
		&agent.LoadAvg15m,
		&agent.LoggedInUsers,
		&agent.OpenFDs,
		&agent.BatteryLevel,
		&agent.BatteryCharging,
		&agent.NetworkType,
		&agent.IsRooted,
		&agent.DeveloperMode,
		&agent.StorageFreeGB,
		&agent.StorageTotalGB,
		&agent.VPNActive,
		&agent.SecurityPatch,
		&agent.CredentialRotatedAt,
		&agent.MDMOffline,
	}
	return rows.Scan(append(columns, extra...)...)
}

// queryAgents runs inside a tenant-scoped transaction when tenantID > 0.
// tenantID == 0 is reserved for internal, deliberately cross-tenant callers
// (GetAllAgents).
func queryAgents(tenantID int, query string, args ...interface{}) ([]models.Agent, error) {

	scan := func(rows *sql.Rows) ([]models.Agent, error) {
		agents := []models.Agent{}
		for rows.Next() {
			var agent models.Agent
			if err := scanAgentMetrics(&agent, rows); err != nil {
				continue
			}
			agents = append(agents, agent)
		}
		return agents, rows.Err()
	}

	if tenantID <= 0 {
		rows, err := database.DB.Query(query, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scan(rows)
	}

	var agents []models.Agent
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		var scanErr error
		agents, scanErr = scan(rows)
		return scanErr
	})
	return agents, err
}

// GetAgentByID returns the agent only if it belongs to tenantID.
func GetAgentByID(id string, tenantID int) (*models.Agent, error) {

	var agent models.Agent
	var collectorHealth []byte

	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		row := tx.QueryRow(`
			SELECT `+agentIdentityCols+
			agentMetricsCols+`, collector_health
			FROM agents a
			WHERE id = $1 AND tenant_id = $2
		`, id, tenantID)
		return scanAgentMetrics(&agent, row, &collectorHealth)
	})
	if err != nil {
		return nil, err
	}
	if len(collectorHealth) > 0 {
		if err := json.Unmarshal(collectorHealth, &agent.CollectorReports); err != nil {
			return nil, err
		}
	}

	return &agent, nil
}

// UpdateAgentHeartbeat persists all metrics from a heartbeat payload.
// All platform-specific fields are stored as-is; missing fields (zero values
// from older agent binaries) are written as NULL via NULLIF where appropriate.
func UpdateAgentHeartbeat(ctx context.Context, req models.HeartbeatRequest, tenantID int, credentialDigest []byte, classifyOS func(string) string) error {
	var collectorHealth string
	if reports := models.ParseCollectorReports(req.CollectorHealth, req.UptimeSeconds); len(reports) > 0 {
		data, err := json.Marshal(reports)
		if err != nil {
			return err
		}
		collectorHealth = string(data)
	}
	var desktopPosture string
	var desktopPostureAge *int
	if report := models.ParseDesktopPosture(req.DesktopPosture); report != nil {
		raw, err := json.Marshal(report.DesktopPosture)
		if err != nil {
			return err
		}
		desktopPosture, desktopPostureAge = string(raw), report.AgeSeconds
	}
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var os, category string
		err := tx.QueryRowContext(ctx, `
		UPDATE agents AS a
		SET last_seen        = clock_timestamp() AT TIME ZONE 'UTC',
		    status           = 'online',
		    version          = $2,
		    uptime_seconds   = $3,
		    mem_alloc_mb     = $4,
		    goroutines       = $5,
		    load_avg_1m      = NULLIF($6, 0.0),
		    load_avg_5m      = NULLIF($7, 0.0),
		    load_avg_15m     = NULLIF($8, 0.0),
		    logged_in_users  = NULLIF($9, 0),
		    open_fds         = NULLIF($10, 0),
		    battery_level    = CASE WHEN $11::int BETWEEN 0 AND 100 THEN $11 ELSE battery_level END,
		    battery_charging = CASE WHEN $11::int BETWEEN 0 AND 100 THEN COALESCE($12, battery_charging) ELSE battery_charging END,
		    network_type     = NULLIF($13, ''),
		    is_rooted        = $14,
		    developer_mode   = $15,
		    storage_free_gb  = CASE WHEN $16::float8 BETWEEN 0 AND $17::float8 AND $17 > 0 THEN $16 END,
		    storage_total_gb = NULLIF($17, 0.0),
		    vpn_active       = $18,
		    security_patch   = NULLIF($19, ''),
		    collector_health = CASE WHEN a.platform_category IN ('linux', 'windows') THEN NULLIF($22, '')::jsonb END,
		    desktop_posture = CASE WHEN a.platform_category IN ('linux', 'windows') THEN NULLIF($23, '')::jsonb END,
		    desktop_posture_at = CASE WHEN a.platform_category IN ('linux', 'windows') AND $24::int IS NOT NULL
		        THEN clock_timestamp() - $24 * interval '1 second' END
		WHERE id = $1 AND tenant_id = $20 AND token_digest = $21
		  AND EXISTS (SELECT 1 FROM tenants t WHERE t.id=$20 AND t.is_active)
		  AND NOT EXISTS (
			SELECT 1 FROM mdm_devices d
			WHERE d.tenant_id=a.tenant_id AND d.agent_id=a.id AND d.status IN ('blocked','unenrolled')
		  )
		RETURNING COALESCE(os, ''), COALESCE(platform_category, 'other')
	`,
			req.AgentID,
			req.Version,
			req.UptimeSeconds,
			req.MemAllocMB,
			req.Goroutines,
			req.LoadAvg1m,
			req.LoadAvg5m,
			req.LoadAvg15m,
			req.LoggedInUsers,
			req.OpenFDs,
			req.BatteryLevel,
			req.BatteryCharging,
			req.NetworkType,
			req.IsRooted,
			req.DeveloperMode,
			req.StorageFreeGB,
			req.StorageTotalGB,
			req.VPNActive,
			req.SecurityPatch,
			tenantID,
			credentialDigest,
			collectorHealth,
			desktopPosture,
			desktopPostureAge,
		).Scan(&os, &category)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAgentTokenUnchanged
		}
		if err != nil {
			return err
		}
		if category == "other" && os != "" {
			_, err = tx.ExecContext(ctx, `UPDATE agents SET platform_category = $1 WHERE id = $2 AND tenant_id = $3`, classifyOS(os), req.AgentID, tenantID)
		}
		return err
	})
}
