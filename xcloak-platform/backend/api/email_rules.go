package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func GetTenantSMTPConfig(c *gin.Context) {
	cfg, err := repositories.GetTenantSMTPConfig(c.Request.Context(), tenantIDFromContext(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load SMTP configuration"})
		return
	}
	cfg.Password = ""
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusOK, cfg)
}

func SaveTenantSMTPConfig(c *gin.Context) {
	var body models.TenantSMTPConfig
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid SMTP configuration"})
		return
	}
	body.TenantID = tenantIDFromContext(c)
	if err := repositories.UpsertTenantSMTPConfig(c.Request.Context(), body); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not save SMTP configuration"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "SMTP configuration saved"})
}

func GetEmailRules(c *gin.Context) {
	type rule struct {
		ID        int        `json:"id"`
		Name      string     `json:"name"`
		Severity  string     `json:"severity"`
		Recipient string     `json:"recipient"`
		Enabled   bool       `json:"enabled"`
		CreatedAt *time.Time `json:"created_at"`
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	rules := []rule{}
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id,name,severity,recipient,COALESCE(enabled,false),created_at
			FROM email_alert_rules WHERE tenant_id=$1 ORDER BY created_at DESC,id DESC`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r rule
			if err := rows.Scan(&r.ID, &r.Name, &r.Severity, &r.Recipient, &r.Enabled, &r.CreatedAt); err != nil {
				return err
			}
			rules = append(rules, r)
		}
		return rows.Err()
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load email rules"})
		return
	}
	c.JSON(http.StatusOK, rules)
}

func CreateEmailRule(c *gin.Context) {
	var body struct {
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Recipient string `json:"recipient"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide an email rule name and recipient"})
		return
	}
	body.Severity = strings.ToLower(strings.TrimSpace(body.Severity))
	switch body.Severity {
	case "":
		body.Severity = "critical"
	case "critical", "high", "medium", "low", "info", "any":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported severity"})
		return
	}
	raw, err := json.Marshal([]string{body.Recipient})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid recipient"})
		return
	}
	recipients, err := services.ReportRecipients(string(raw))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	var id int
	err = database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO email_alert_rules (name,severity,recipient,tenant_id)
			VALUES ($1,$2,$3,$4) RETURNING id`, strings.TrimSpace(body.Name), body.Severity, recipients[0], tid).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create the email rule"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "message": "email rule created"})
}

func ToggleEmailRule(c *gin.Context) {
	id, parseErr := strconv.Atoi(c.Param("id"))
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if parseErr != nil || id < 1 || c.ShouldBindJSON(&body) != nil || body.Enabled == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide the email rule ID and an enabled value"})
		return
	}
	changeEmailRule(c, `UPDATE email_alert_rules SET enabled=$3 WHERE id=$1 AND tenant_id=$2 RETURNING id`,
		id, *body.Enabled)
}

func DeleteEmailRule(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid email rule ID"})
		return
	}
	changeEmailRule(c, `DELETE FROM email_alert_rules WHERE id=$1 AND tenant_id=$2 RETURNING id`, id)
}

func changeEmailRule(c *gin.Context, query string, id int, values ...any) {
	ctx, tid := c.Request.Context(), tenantIDFromContext(c)
	args := append([]any{id, tid}, values...)
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		var changed int
		return tx.QueryRowContext(ctx, query, args...).Scan(&changed)
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "email rule not found"})
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not change the email rule"})
	default:
		c.JSON(http.StatusOK, gin.H{"message": "email rule updated"})
	}
}

func TestEmailRule(c *gin.Context) {
	var body struct {
		Recipient string `json:"recipient"`
	}
	if c.ShouldBindJSON(&body) != nil || body.Recipient == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "recipient required"})
		return
	}
	if err := services.SendTestEmail(body.Recipient, tenantIDFromContext(c)); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "failed to send test email: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "test email sent to " + body.Recipient})
}
