package api

import (
	"database/sql"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
)

const agentAuthenticationLog = "(log_source IN ('auth.log','secure','journal.auth','Security','Security-PS') OR parsed_fields ? 'auth_result')"

// GetAgentLoginHistory returns observed authentication receipts.
func GetAgentLoginHistory(c *gin.Context) {
	id := c.Param("id")
	if !agentOwnedBy404(c, id) {
		return
	}
	c.Header("Cache-Control", "private, no-store")
	viewer := c.GetString("role") == "viewer"
	type row struct {
		ID        int        `json:"id"`
		Username  string     `json:"username,omitempty"`
		TTY       string     `json:"tty,omitempty"`
		IP        string     `json:"ip,omitempty"`
		Method    string     `json:"method"`
		Status    string     `json:"status"`
		Message   string     `json:"message,omitempty"`
		Timestamp time.Time  `json:"timestamp"`
		EventAt   *time.Time `json:"event_at,omitempty"`
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	items := []row{}
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT id, COALESCE(NULLIF(parsed_fields->>'user',''),parsed_fields->>'target_user',''),
			       COALESCE(parsed_fields->>'tty',''), COALESCE(parsed_fields->>'src_ip',''),
			       COALESCE(parsed_fields->>'auth_method',''), COALESCE(parsed_fields->>'auth_result',''),
			       LEFT(COALESCE(log_message,''),2048), collected_at AT TIME ZONE 'UTC',
			       COALESCE(parsed_fields->>'timestamp','')
			FROM endpoint_logs WHERE agent_id=$1 AND tenant_id=$2 AND collected_at IS NOT NULL
			AND `+agentAuthenticationLog+`
			ORDER BY collected_at DESC, id DESC LIMIT 100`, id, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r row
			var reported string
			if err := rows.Scan(&r.ID, &r.Username, &r.TTY, &r.IP, &r.Method, &r.Status, &r.Message, &r.Timestamp, &reported); err != nil {
				return err
			}
			// A year and explicit time zone are required to place the reported
			// event on a timeline. Older syslog timestamps can omit both.
			if eventAt, err := time.Parse(time.RFC3339Nano, reported); err == nil {
				utc := eventAt.UTC()
				r.EventAt = &utc
			}
			if viewer {
				r.Username, r.TTY, r.IP, r.Message = "", "", "", ""
				switch r.Method {
				case "ssh", "password", "publickey", "keyboard-interactive", "gssapi-with-mic":
				default:
					r.Method = ""
				}
				switch r.Status {
				case "success", "failure", "explicit", "logoff":
				default:
					r.Status = ""
				}
			}
			items = append(items, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(500, gin.H{"error": "unable to read authentication receipts"})
		return
	}
	c.JSON(200, items)
}

// auditEntry is the shape returned by GetAgentAuditHistory.
type auditEntry struct {
	Action      string     `json:"action"`
	Actor       string     `json:"actor"`
	Status      string     `json:"status"`
	Timestamp   time.Time  `json:"timestamp"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Detail      string     `json:"detail,omitempty"`
}

// GetAgentAuditHistory — GET /api/agents/:id/audit-history
// Returns task requests and credential rotations for this endpoint. The
// registration anchor comes from the agent record.
func GetAgentAuditHistory(c *gin.Context) {
	id := c.Param("id")
	if !agentOwnedBy404(c, id) {
		return
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	events := []auditEntry{}
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var registeredAt time.Time
		if err := tx.QueryRowContext(ctx,
			`SELECT created_at AT TIME ZONE 'UTC' FROM agents WHERE id=$1 AND tenant_id=$2`, id, tid).Scan(&registeredAt); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT action, actor, status, occurred, completed_at, detail
			FROM (
				SELECT task_type AS action, COALESCE(requested_by,'') AS actor, status,
				       created_at AT TIME ZONE 'UTC' AS occurred,
				       completed_at AT TIME ZONE 'UTC' AS completed_at, ''::text AS detail, id
				FROM agent_tasks
				WHERE agent_id=$1 AND tenant_id=$2
				UNION ALL
				SELECT 'agent_token_rotated', COALESCE(username,''), 'completed',
				       created_at AT TIME ZONE 'UTC', NULL::timestamptz, details, id
				FROM audit_logs
				WHERE tenant_id=$2 AND action='AGENT_TOKEN_ROTATED'
				  AND details='token rotated for agent #' || $1::integer::text
			) AS history
			ORDER BY occurred DESC NULLS LAST, id DESC LIMIT 100
		`, id, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e auditEntry
			if err := rows.Scan(&e.Action, &e.Actor, &e.Status, &e.Timestamp, &e.CompletedAt, &e.Detail); err != nil {
				return err
			}
			events = append(events, e)
		}
		events = append(events, auditEntry{
			Action: "agent_registered", Actor: "system", Status: "completed", Timestamp: registeredAt,
		})
		return rows.Err()
	})
	if err != nil {
		c.JSON(500, gin.H{"error": "unable to read agent audit history"})
		return
	}
	c.JSON(200, events)
}
