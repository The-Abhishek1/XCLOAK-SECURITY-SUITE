package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// ErrInvalidArtifactType is returned when a caller requests a forensic
// artifact type outside the strict read-only collection allowlist.
var ErrInvalidArtifactType = errors.New("unsupported or disallowed forensic artifact type")

// defaultArtifactTypes is the standard forensic collection suite.
//
// "process_snapshot" (rich: parent tree, cmdline, hashes, modules, open
// files) was listed here but was never implemented as an agent task type —
// every collection using these defaults dispatched a task the agent could
// only answer with "unknown task type", permanently failing 1 of 8 (or 1 of
// 3 for quickArtifactTypes) artifacts on every single run. Removed until a
// real agent-side handler for it exists; collect_processes already covers
// the lightweight case.
var defaultArtifactTypes = []string{
	"collect_processes", // lightweight snapshot (lower agent overhead)
	"collect_connections",
	"collect_services",
	"collect_packages",
	"collect_users",
	"collect_auth_logs",
	"collect_file_hashes",
}

// allowedForensicArtifactTypes strictly allowlists read-only forensic
// collection tasks so DFIR collection endpoints can never dispatch arbitrary
// or destructive agent task types (e.g. execute_script, isolate_host).
var allowedForensicArtifactTypes = map[string]bool{
	"collect_processes":   true,
	"collect_connections": true,
	"collect_services":    true,
	"collect_packages":    true,
	"collect_users":       true,
	"collect_auth_logs":   true,
	"collect_file_hashes": true,
}

// ValidateForensicArtifactTypes validates and deduplicates requested artifact
// types against the read-only forensic collection allowlist. Empty input falls
// back to defaultArtifactTypes.
func ValidateForensicArtifactTypes(artifactTypes []string) ([]string, error) {
	if len(artifactTypes) == 0 {
		out := make([]string, len(defaultArtifactTypes))
		copy(out, defaultArtifactTypes)
		return out, nil
	}
	seen := make(map[string]bool, len(artifactTypes))
	validated := make([]string, 0, len(artifactTypes))
	for _, raw := range artifactTypes {
		t := strings.TrimSpace(raw)
		if !allowedForensicArtifactTypes[t] {
			return nil, fmt.Errorf("%w: %q", ErrInvalidArtifactType, raw)
		}
		if !seen[t] {
			seen[t] = true
			validated = append(validated, t)
		}
	}
	return validated, nil
}

// quickArtifactTypes is a faster subset for high-urgency collections.
var quickArtifactTypes = []string{
	"collect_processes",
	"collect_connections",
	"collect_auth_logs",
}

// TriggerForensicCollection creates a collection record and queues artifact
// collection tasks for the given agent. Returns the new collection ID.
func TriggerForensicCollection(agentID, tenantID int, incidentID *int, label, username string, artifactTypes []string) (int, error) {
	validated, err := ValidateForensicArtifactTypes(artifactTypes)
	if err != nil {
		return 0, err
	}
	artifactTypes = validated

	var collID int
	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO forensic_collections
			  (tenant_id, incident_id, agent_id, label, status, artifact_types, triggered_by, started_at)
			VALUES ($1,$2,$3,$4,'running',$5,$6,NOW())
			RETURNING id`,
			tenantID, incidentID, agentID, label, pq.Array(artifactTypes), username,
		).Scan(&collID)
	})
	if err != nil {
		return 0, err
	}

	// Queue each artifact task; errors are non-fatal (best-effort)
	payload, _ := json.Marshal(map[string]any{"collection_id": collID}) // #nosec G104 -- error is intentionally ignored at this call site
	for _, taskType := range artifactTypes {
		task := models.AgentTask{
			AgentID:  agentID,
			TaskType: taskType,
			Payload:  payload,
			Status:   "pending",
		}
		if err := CreateTask(task, tenantID); err != nil {
			log.Printf("[DFIR] queue task %s for agent %d: %v", taskType, agentID, err)
		}
	}

	// Background: poll task completion and finalize collection
	go monitorCollection(collID, tenantID, agentID, artifactTypes)
	return collID, nil
}

func monitorCollection(collID, tenantID, agentID int, artifactTypes []string) {
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(15 * time.Second)

		// Count completed tasks that reference this collection
		var done int
		database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			return tx.QueryRow(`
				SELECT COUNT(*) FROM agent_tasks
				WHERE agent_id=$1 AND status='completed'
				  AND payload::jsonb->>'collection_id' = $2::text
				  AND task_type = ANY($3)`,
				agentID, collID, pq.Array(artifactTypes),
			).Scan(&done)
		})

		if done >= len(artifactTypes) {
			database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
				_, err := tx.Exec(`
					UPDATE forensic_collections SET status='completed', completed_at=NOW()
					WHERE id=$1`, collID)
				return err
			})
			log.Printf("[DFIR] collection #%d completed (%d artifacts)", collID, done)
			return
		}
	}
	// Timeout — mark partial
	database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		_, err := tx.Exec(`
			UPDATE forensic_collections SET status='partial', completed_at=NOW()
			WHERE id=$1`, collID)
		return err
	})
}

// StoreForensicArtifact persists a task result as a forensic artifact.
// Called by the task-completion handler when payload has a collection_id.
func StoreForensicArtifact(collID, tenantID, agentID int, artifactType string, data json.RawMessage) error {
	// Count items in the JSON array
	items := []json.RawMessage{}
	json.Unmarshal(data, &items) // #nosec G104 -- error is intentionally ignored at this call site

	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`
			INSERT INTO forensic_artifacts (collection_id, tenant_id, agent_id, artifact_type, data, item_count)
			VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT DO NOTHING`,
			collID, tenantID, agentID, artifactType, data, len(items))
		return err
	})
}

// ── Query ──────────────────────────────────────────────────────────────────

func ListForensicCollections(tenantID, limit int) ([]models.ForensicCollection, error) {
	out := []models.ForensicCollection{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT fc.id, fc.tenant_id, fc.incident_id, fc.agent_id,
			       COALESCE(a.hostname,'') AS hostname,
			       fc.label, fc.status, fc.artifact_types, fc.triggered_by,
			       fc.started_at, fc.completed_at, fc.created_at,
			       COUNT(fa.id) AS artifact_count
			FROM forensic_collections fc
			LEFT JOIN agents a ON a.id=fc.agent_id
			LEFT JOIN forensic_artifacts fa ON fa.collection_id=fc.id
			WHERE fc.tenant_id=$1
			GROUP BY fc.id, a.hostname
			ORDER BY fc.created_at DESC LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c models.ForensicCollection
			rows.Scan(&c.ID, &c.TenantID, &c.IncidentID, &c.AgentID, &c.AgentHostname, // #nosec G104 -- error is intentionally ignored at this call site
				&c.Label, &c.Status, pq.Array(&c.ArtifactTypes),
				&c.TriggeredBy, &c.StartedAt, &c.CompletedAt, &c.CreatedAt, &c.ArtifactCount)
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

func GetCollectionArtifacts(collID, tenantID int) ([]models.ForensicArtifact, error) {
	out := []models.ForensicArtifact{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, collection_id, tenant_id, agent_id, artifact_type, data, item_count, collected_at
			FROM forensic_artifacts WHERE collection_id=$1 AND tenant_id=$2
			ORDER BY collected_at`, collID, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a models.ForensicArtifact
			rows.Scan(&a.ID, &a.CollectionID, &a.TenantID, &a.AgentID, // #nosec G104 -- error is intentionally ignored at this call site
				&a.ArtifactType, &a.Data, &a.ItemCount, &a.CollectedAt)
			out = append(out, a)
		}
		return nil
	})
	return out, err
}

// BuildForensicTimeline merges alerts + logs + network connections for the
// time window around an incident into a unified chronological event list.
func BuildForensicTimeline(incidentID, tenantID int) ([]models.ForensicTimelineEvent, error) {
	events := []models.ForensicTimelineEvent{}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		// Get incident time window
		var start, end time.Time
		err := tx.QueryRow(`
			SELECT created_at, COALESCE(resolved_at, NOW()) FROM incidents
			WHERE id=$1 AND tenant_id=$2`, incidentID, tenantID,
		).Scan(&start, &end)
		if err != nil {
			return fmt.Errorf("incident not found")
		}
		// Expand window ±1h to capture context
		windowStart := start.Add(-1 * time.Hour)
		windowEnd := end.Add(1 * time.Hour)

		// Alerts
		rows, err := tx.Query(`
			SELECT a.id, COALESCE(a.rule_name,''), COALESCE(a.severity,''), a.created_at,
			       COALESCE(ag.hostname,'') AS hostname, COALESCE(a.agent_id,0)
			FROM alerts a LEFT JOIN agents ag ON ag.id=a.agent_id
			WHERE a.tenant_id=$1 AND a.created_at BETWEEN $2 AND $3
			ORDER BY a.created_at LIMIT 200`, tenantID, windowStart, windowEnd)
		if err != nil {
			return fmt.Errorf("timeline alerts query: %w", err)
		}
		for rows.Next() {
			var e models.ForensicTimelineEvent
			var ruleName string
			e.Source = "alert"
			if err := rows.Scan(&e.RawID, &ruleName, &e.Severity, &e.Time, &e.Hostname, &e.AgentID); err == nil {
				e.EventType = "alert"
				e.Summary = ruleName
				events = append(events, e)
			}
		}
		rows.Close() // #nosec G104 -- error is intentionally ignored at this call site

		// Logs
		rows2, err := tx.Query(`
			SELECT id, COALESCE(log_source,''), COALESCE(log_message,''), collected_at, COALESCE(agent_id,0)
			FROM endpoint_logs WHERE tenant_id=$1 AND collected_at BETWEEN $2 AND $3
			ORDER BY collected_at LIMIT 300`, tenantID, windowStart, windowEnd)
		if err != nil {
			return fmt.Errorf("timeline logs query: %w", err)
		}
		for rows2.Next() {
			var e models.ForensicTimelineEvent
			var src, msg string
			e.Source = "log"
			if err := rows2.Scan(&e.RawID, &src, &msg, &e.Time, &e.AgentID); err == nil {
				e.EventType = src
				if len(msg) > 120 {
					msg = msg[:120] + "…"
				}
				e.Summary = msg
				events = append(events, e)
			}
		}
		rows2.Close() // #nosec G104 -- error is intentionally ignored at this call site

		// Network connections
		rows3, err := tx.Query(`
			SELECT ec.id, COALESCE(ag.hostname,''), COALESCE(ec.remote_address,''), COALESCE(ec.protocol,''), COALESCE(ec.process_name,''), ec.collected_at, COALESCE(ec.agent_id,0)
			FROM endpoint_connections ec
			LEFT JOIN agents ag ON ag.id=ec.agent_id
			WHERE ec.tenant_id=$1 AND ec.collected_at BETWEEN $2 AND $3
			ORDER BY ec.collected_at LIMIT 200`, tenantID, windowStart, windowEnd)
		if err != nil {
			return fmt.Errorf("timeline connections query: %w", err)
		}
		for rows3.Next() {
			var e models.ForensicTimelineEvent
			var remoteAddr, proto, procName string
			e.Source = "connection"
			e.EventType = "network"
			if err := rows3.Scan(&e.RawID, &e.Hostname, &remoteAddr, &proto, &procName, &e.Time, &e.AgentID); err == nil {
				if procName != "" {
					e.Summary = fmt.Sprintf("%s (%s) → %s", procName, proto, remoteAddr)
				} else {
					e.Summary = fmt.Sprintf("Connection (%s) → %s", proto, remoteAddr)
				}
				events = append(events, e)
			}
		}
		rows3.Close() // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Sort all by time
	sort.Slice(events, func(i, j int) bool {
		return events[i].Time.Before(events[j].Time)
	})
	return events, nil
}
