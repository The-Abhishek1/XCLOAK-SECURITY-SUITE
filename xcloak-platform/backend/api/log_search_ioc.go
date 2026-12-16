package api

import (
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
)

type logIndicator struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func GetLogIOCMatches(c *gin.Context) {
	var body struct {
		Indicators []logIndicator `json:"indicators"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 200<<10)
	if c.ShouldBindJSON(&body) != nil || len(body.Indicators) > 500 {
		c.JSON(400, gin.H{"error": "provide up to 500 log indicators"})
		return
	}
	for _, indicator := range body.Indicators {
		if len(indicator.Value) == 0 || len(indicator.Value) > 2048 {
			c.JSON(400, gin.H{"error": "invalid log indicator length"})
			return
		}
		switch indicator.Type {
		case "ip", "domain", "url", "hash":
		default:
			c.JSON(400, gin.H{"error": "invalid log indicator type"})
			return
		}
	}
	type match struct {
		logIndicator
		Severity string `json:"severity"`
	}
	matches := []match{}
	encoded, err := json.Marshal(body.Indicators)
	if err != nil {
		writeLogSearchError(c, err)
		return
	}
	ctx, tenantID := c.Request.Context(), tenantIDFromContext(c)
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT DISTINCT requested.type, requested.value, COALESCE(i.severity, '')
			FROM jsonb_to_recordset($2::jsonb) AS requested(type text, value text)
			JOIN iocs i ON i.type = requested.type
				AND CASE WHEN requested.type = 'url' THEN i.indicator = requested.value
					ELSE lower(i.indicator) = lower(requested.value) END
			WHERE i.tenant_id = $1 AND i.enabled AND (i.expires_at IS NULL OR i.expires_at > NOW())
			ORDER BY requested.type, requested.value, COALESCE(i.severity, '')`, tenantID, string(encoded))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row match
			if err := rows.Scan(&row.Type, &row.Value, &row.Severity); err != nil {
				return err
			}
			matches = append(matches, row)
		}
		return rows.Err()
	})
	if err != nil {
		writeLogSearchError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"matches": matches})
}
