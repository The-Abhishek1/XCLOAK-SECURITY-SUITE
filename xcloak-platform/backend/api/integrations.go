package api

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

// GetIntegrations — GET /api/integrations
func GetIntegrations(c *gin.Context) {
	result, err := services.GetIntegrations(tenantIDFromContext(c))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if result == nil {
		result = []map[string]any{}
	}

	for _, row := range result {
		cfg, ok := row["config"].(map[string]any)
		if !ok {
			continue
		}
		switch row["name"] {
		case "oidc":
			if _, has := cfg["client_secret"]; has {
				cfg["client_secret"] = "••••••••" // #nosec G101 -- redaction placeholder
			}
		case "splunk":
			row["audit_stream_configured"] = services.IsKafkaEnabled()
			if token, _ := cfg["token"].(string); token != "" {
				cfg["token"] = services.SplunkTokenMask
			}
		}
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(200, result)
}

// SaveIntegration — PUT /api/integrations/:name
func SaveIntegration(c *gin.Context) {
	name := c.Param("name")
	var body struct {
		Enabled bool           `json:"enabled"`
		Config  map[string]any `json:"config"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	// Callers that only want to flip `enabled` (e.g. the mobile toggle
	// switch) send no config at all — without this, that request would
	// wipe out the integration's existing config on every toggle.
	if body.Config == nil {
		existing, err := services.GetIntegrations(tenantIDFromContext(c))
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to read integration settings"})
			return
		}
		for _, row := range existing {
			if row["name"] == name {
				body.Config, _ = row["config"].(map[string]any)
				break
			}
		}
		if body.Config == nil {
			body.Config = map[string]any{}
		}
	}
	// GetIntegrations redacts oidc's client_secret, so the settings UI can
	// only ever echo back the placeholder, never the real value — if the
	// admin saves without re-entering it, keep the previously stored secret
	// instead of overwriting it with an empty/redacted string.
	if name == "oidc" {
		if secret, _ := body.Config["client_secret"].(string); secret == "" || secret == "••••••••" { // #nosec G101 -- compares against the redaction placeholder
			if existing, err := services.GetIntegrations(tenantIDFromContext(c)); err == nil {
				for _, row := range existing {
					if row["name"] != "oidc" {
						continue
					}
					if cfg, ok := row["config"].(map[string]any); ok {
						body.Config["client_secret"] = cfg["client_secret"]
					}
				}
			}
		}
	}

	tenantID := tenantIDFromContext(c)
	actor := usernameFromContext(c)
	err := services.SaveIntegration(name, body.Enabled, body.Config, actor, tenantID)
	if errors.Is(err, services.ErrSplunkConfig) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to save integration"})
		return
	}
	services.LogTenantEvent(tenantID, "INTEGRATION_SAVE", fmt.Sprintf("%s enabled=%t", name, body.Enabled), actor)
	c.JSON(http.StatusOK, gin.H{"message": "saved"})
}

// TestIntegration — POST /api/integrations/:name/test
func TestIntegration(c *gin.Context) {
	name, tenantID := c.Param("name"), tenantIDFromContext(c)
	if name == "splunk" {
		result, err := services.TestSplunkDelivery(c.Request.Context(), tenantID)
		switch {
		case errors.Is(err, services.ErrSplunkDisabled):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		case errors.Is(err, services.ErrSplunkConfig):
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		case err != nil:
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to load Splunk integration"})
		default:
			c.JSON(http.StatusOK, result)
		}
		return
	}
	switch name {
	case "webhook", "slack", "pagerduty", "teams", "jira", "servicenow", "opsgenie", "datadog":
		go services.FireTestWebhook(name, tenantID)
		c.JSON(http.StatusOK, gin.H{"message": "test event queued for " + name})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "this integration has no connection test"})
	}
}

// GetWebhookDeliveries — GET /api/integrations/deliveries
func GetWebhookDeliveries(c *gin.Context) {
	result, err := services.GetWebhookDeliveries(tenantIDFromContext(c), c.Query("integration"))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if result == nil {
		result = []map[string]any{}
	}
	c.JSON(200, result)
}

// GenerateInstallToken — POST /api/integrations/install-tokens
func GenerateInstallToken(c *gin.Context) {
	var body struct {
		Label string `json:"label"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid install token request"})
		return
	}
	token := randomHex(32)
	tenantID := tenantIDFromContext(c)
	if !services.CheckAgentLimit(tenantID) {
		c.JSON(402, gin.H{
			"error":   "agent_limit_reached",
			"message": "Your active plan or license agent limit has been reached. Upgrade in Settings -> Billing & Licensing to enroll additional endpoints.",
		})
		return
	}
	ctx := c.Request.Context()
	var id int
	var expiresAt time.Time
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
      INSERT INTO agent_install_tokens (token, label, created_by, tenant_id)
      VALUES ($1,$2,$3,$4) RETURNING id, expires_at`,
			token, body.Label, c.GetString("username"), tenantID).Scan(&id, &expiresAt)
	})
	if err != nil {
		c.JSON(500, gin.H{"error": "unable to generate install token"})
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(200, gin.H{"id": id, "token": token, "expires_at": expiresAt, "expires_in": "24 hours", "label": body.Label})
}

// GetInstallTokenStatus reports only enrollment metadata for one install token.
func GetInstallTokenStatus(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(400, gin.H{"error": "invalid install token ID"})
		return
	}
	tenantID := tenantIDFromContext(c)
	ctx := c.Request.Context()
	var expiresAt sql.NullTime
	var agentID sql.NullInt64
	var hostname, platform sql.NullString
	var lastSeen sql.NullTime
	var rotatedAt *time.Time
	var used, heartbeat, processes bool
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `
       SELECT t.used, t.expires_at, a.id, a.hostname, a.last_seen AT TIME ZONE 'UTC', a.platform_category, a.credential_rotated_at,
              COALESCE(a.version, '') <> '',
              EXISTS (SELECT 1 FROM endpoint_processes p WHERE p.agent_id = a.id AND p.tenant_id = t.tenant_id)
       FROM agent_install_tokens t
       LEFT JOIN agents a ON a.id=t.used_by_agent_id AND a.tenant_id=t.tenant_id
       WHERE t.id=$1 AND t.tenant_id=$2`, id, tenantID).Scan(
			&used, &expiresAt, &agentID, &hostname, &lastSeen, &platform, &rotatedAt, &heartbeat, &processes)
	})
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "install token not found"})
		return
	}
	if err != nil {
		c.JSON(500, gin.H{"error": "unable to check enrollment"})
		return
	}
	result := gin.H{"used": used, "expired": !used && expiresAt.Valid && time.Now().After(expiresAt.Time)}
	if agentID.Valid {
		result["agent_id"] = agentID.Int64
		result["hostname"] = hostname.String
		result["heartbeat_state"] = services.AgentHeartbeatState(time.Now(), lastSeen.Time, platform.String, rotatedAt)
		result["heartbeat_received"] = heartbeat
		result["process_inventory_received"] = processes
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(200, result)
}

// GetInstallTokens — GET /api/integrations/install-tokens
func GetInstallTokens(c *gin.Context) {
	rows, err := database.DB.Query(`
		SELECT id, label, used, created_by, expires_at, created_at
		FROM agent_install_tokens WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 20
	`, tenantIDFromContext(c))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()

	tokens := []map[string]any{}
	for rows.Next() {
		var id int
		var label, createdBy, expiresAt, createdAt string
		var used bool
		if err := rows.Scan(&id, &label, &used, &createdBy, &expiresAt, &createdAt); err == nil {
			tokens = append(tokens, map[string]any{
				"id": id, "label": label, "used": used,
				"created_by": createdBy, "expires_at": expiresAt, "created_at": createdAt,
			})
		}
	}
	if tokens == nil {
		tokens = []map[string]any{}
	}
	c.JSON(200, tokens)
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
