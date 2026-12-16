package repositories

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

var ErrLogSourceUnavailable = errors.New("log source unavailable")

const logSourceColumns = `id, tenant_id, name, source_type, COALESCE(host(ip_address), ''),
	format, COALESCE(device_type, ''), agent_id, enabled, last_event, event_count,
	COALESCE(api_key_hint, ''), created_at`

type logSourceScanner interface {
	Scan(...any) error
}

func scanLogSource(row logSourceScanner) (models.LogSource, error) {
	var src models.LogSource
	err := row.Scan(&src.ID, &src.TenantID, &src.Name, &src.SourceType, &src.IPAddress, &src.Format,
		&src.DeviceType, &src.AgentID, &src.Enabled, &src.LastEvent, &src.EventCount, &src.APIKeyHint, &src.CreatedAt)
	return src, err
}

// Route before a tenant is known. Exact IPs take precedence over wildcard
// sources, including when the matching explicit configuration is disabled.
func GetLogSourceByIP(ctx context.Context, ip string) (*models.LogSource, error) {
	rows, err := database.DB.QueryContext(ctx, `
		SELECT `+logSourceColumns+` FROM log_sources
		WHERE source_type = 'syslog' AND (ip_address = $1::inet OR ip_address IS NULL)
		ORDER BY ip_address NULLS LAST LIMIT 2`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	src, err := scanLogSource(rows)
	if err != nil || !src.Enabled || src.AgentID == nil {
		return nil, err
	}
	if rows.Next() {
		next, err := scanLogSource(rows)
		if err != nil || next.IPAddress == src.IPAddress {
			return nil, err
		}
	}
	return &src, rows.Err()
}

func GetLogSourceByAPIKey(ctx context.Context, keyHash string) (*models.LogSource, error) {
	src, err := scanLogSource(database.DB.QueryRowContext(ctx, `
		SELECT `+logSourceColumns+` FROM log_sources
		WHERE api_key = $1 AND source_type = 'http' AND enabled AND agent_id IS NOT NULL`, keyHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &src, err
}

func GetLogSources(tenantID int) ([]models.LogSource, error) {
	rows, err := database.DB.Query(`
		SELECT `+logSourceColumns+` FROM log_sources WHERE tenant_id = $1 ORDER BY id DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.LogSource{}
	for rows.Next() {
		src, err := scanLogSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

func GetLogSource(ctx context.Context, id, tenantID int) (models.LogSource, error) {
	return scanLogSource(database.DB.QueryRowContext(ctx, `
		SELECT `+logSourceColumns+` FROM log_sources WHERE id = $1 AND tenant_id = $2`, id, tenantID))
}

// CreateLogSource creates a dedicated virtual agent and source as one transaction.
func CreateLogSource(src *models.LogSource) (id int, plaintextKey string, err error) {
	var keyHash, keyHint string
	if src.SourceType == "http" {
		plaintextKey, keyHash, err = generateAPIKey()
		if err != nil {
			return 0, "", err
		}
		keyHint = plaintextKey[:4] + "..." + plaintextKey[len(plaintextKey)-4:]
	}
	var identity [16]byte
	if _, err = rand.Read(identity[:]); err != nil {
		return 0, "", err
	}
	var agentID int
	err = database.WithTenantTx(context.Background(), src.TenantID, func(tx *sql.Tx) error {
		err := tx.QueryRow(`
			INSERT INTO agents (machine_id, hostname, os, ip_address, status, tenant_id)
			VALUES ($1, $2, COALESCE(NULLIF($3, ''), 'network'), $4, 'online', $5)
			RETURNING id
		`, "logsource-"+hex.EncodeToString(identity[:]), src.Name, src.DeviceType, src.IPAddress,
			src.TenantID).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("creating log source agent: %w", err)
		}
		return tx.QueryRow(`
			INSERT INTO log_sources (tenant_id, name, source_type, ip_address, api_key, api_key_hint,
			                         format, device_type, agent_id)
			VALUES ($1, $2, $3, NULLIF($4, '')::inet, NULLIF($5, ''), $6, $7, $8, $9)
			RETURNING id, created_at
		`, src.TenantID, src.Name, src.SourceType, src.IPAddress, keyHash, keyHint, src.Format,
			src.DeviceType, agentID).Scan(&id, &src.CreatedAt)
	})
	if err != nil {
		return 0, "", err
	}
	src.AgentID, src.APIKeyHint = &agentID, keyHint
	return id, plaintextKey, nil
}

func UpdateLogSource(ctx context.Context, id, tenantID int, name, deviceType, format *string, enabled bool) error {
	return database.DB.QueryRowContext(ctx, `
		UPDATE log_sources SET name = COALESCE($3, name), device_type = COALESCE($4, device_type),
		                       format = COALESCE($5, format), enabled = $6
		WHERE id = $1 AND tenant_id = $2 RETURNING id
	`, id, tenantID, name, deviceType, format, enabled).Scan(&id)
}

// Removing the routing configuration leaves the virtual agent and its event history intact.
func DeleteLogSource(id, tenantID int) error {
	count, err := BulkLogSources(context.Background(), tenantID, []int{id}, "delete")
	if err == nil && count == 0 {
		return sql.ErrNoRows
	}
	return err
}

func BulkLogSources(ctx context.Context, tenantID int, ids []int, action string) (int64, error) {
	query := `DELETE FROM log_sources WHERE tenant_id = $1 AND id = ANY($2)`
	args := []any{tenantID, pq.Array(ids)}
	if action != "delete" {
		query = `UPDATE log_sources SET enabled = $3
		         WHERE tenant_id = $1 AND id = ANY($2) AND enabled <> $3`
		args = append(args, action == "enable")
	}
	result, err := database.DB.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

type LogSourceWindows struct {
	Minute int64
	Day    int64
}

func GetLogSourceWindows(ctx context.Context, tenantID int, sourceID *int, asOf time.Time) (map[int]LogSourceWindows, error) {
	windows := make(map[int]LogSourceWindows)
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			WITH source_agents AS (
				SELECT a.id FROM log_sources s
				JOIN agents a ON a.id = s.agent_id AND a.tenant_id = s.tenant_id
				WHERE s.tenant_id = $1 AND a.machine_id LIKE 'logsource-%'
				GROUP BY a.id HAVING COUNT(*) = 1 AND ($3::int IS NULL OR MIN(s.id) = $3)
			)
			SELECT a.id, COUNT(l.id) FILTER (WHERE l.collected_at >= ($2::timestamptz AT TIME ZONE 'UTC') - INTERVAL '1 minute'), COUNT(l.id)
			FROM source_agents a
			LEFT JOIN endpoint_logs l ON l.tenant_id = $1 AND l.agent_id = a.id
				AND l.collected_at >= ($2::timestamptz AT TIME ZONE 'UTC') - INTERVAL '24 hours'
				AND l.collected_at <= ($2::timestamptz AT TIME ZONE 'UTC')
			GROUP BY a.id
		`, tenantID, asOf, sourceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int
			var w LogSourceWindows
			if err := rows.Scan(&id, &w.Minute, &w.Day); err != nil {
				return err
			}
			windows[id] = w
		}
		return rows.Err()
	})
	return windows, err
}

type LogSourceEntry struct {
	ID          int       `json:"id"`
	LogSource   string    `json:"log_source"`
	LogMessage  string    `json:"log_message"`
	Format      string    `json:"format"`
	Truncated   bool      `json:"truncated"`
	CollectedAt time.Time `json:"collected_at"`
}

func GetRecentLogSourceEntries(ctx context.Context, src models.LogSource) ([]LogSourceEntry, error) {
	logs := []LogSourceEntry{}
	err := database.WithTenantTx(ctx, src.TenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT id, COALESCE(log_source, ''), LEFT(COALESCE(log_message, ''), 4096),
			       COALESCE(parsed_fields->>'format', ''), COALESCE(length(log_message) > 4096, false),
			       collected_at AT TIME ZONE 'UTC'
			FROM endpoint_logs WHERE tenant_id = $1 AND agent_id = $2
			  AND EXISTS (SELECT 1 FROM agents WHERE id = $2 AND tenant_id = $1 AND machine_id LIKE 'logsource-%')
			  AND (SELECT COUNT(*) FROM log_sources WHERE agent_id = $2 AND tenant_id = $1) = 1
			ORDER BY collected_at DESC, id DESC LIMIT 50
		`, src.TenantID, src.AgentID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var entry LogSourceEntry
			if err := rows.Scan(&entry.ID, &entry.LogSource, &entry.LogMessage, &entry.Format, &entry.Truncated, &entry.CollectedAt); err != nil {
				return err
			}
			logs = append(logs, entry)
		}
		return rows.Err()
	})
	return logs, err
}

func HashAPIKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func generateAPIKey() (plaintext, hash string, err error) {
	var b [32]byte
	if _, err = rand.Read(b[:]); err != nil {
		return "", "", err
	}
	plaintext = hex.EncodeToString(b[:])
	return plaintext, HashAPIKey(plaintext), nil
}
