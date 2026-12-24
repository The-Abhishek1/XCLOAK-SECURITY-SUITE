package api

import (
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

type logNameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// GetLiveLogStats returns stored log counts for a tenant or a selected endpoint.
func GetLiveLogStats(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	var agentID int
	if scope, present := c.GetQuery("agent_id"); present {
		var err error
		agentID, err = strconv.Atoi(scope)
		if err != nil || agentID <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent id"})
			return
		}
		if !agentOwnedBy404(c, scope) {
			return
		}
	}

	var out struct {
		TotalLogs    int64          `json:"total_logs"`
		LastHourLogs int64          `json:"last_hour_logs"`
		TopSources   []logNameCount `json:"top_sources"`
		TopHosts     []logNameCount `json:"top_hosts"`
		TopUsers     []logNameCount `json:"top_users"`
	}

	ctx := c.Request.Context()
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		const scope = ` FROM endpoint_logs el JOIN agents a ON a.id = el.agent_id AND a.tenant_id = el.tenant_id
			WHERE el.tenant_id = $1 AND ($2 = 0 OR el.agent_id = $2)`
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*),
			COUNT(*) FILTER (WHERE collected_at >= (NOW() AT TIME ZONE 'UTC') - INTERVAL '1 hour')`+
			scope, tenantID, agentID).Scan(&out.TotalLogs, &out.LastHourLogs)
		if err != nil {
			return err
		}

		top := func(field string) ([]logNameCount, error) {
			// Field expressions are supplied by the fixed list below.
			rows, err := tx.QueryContext(ctx, "SELECT "+field+" AS name, COUNT(*) AS cnt"+scope+ // #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
				" AND "+field+" IS NOT NULL GROUP BY name ORDER BY cnt DESC, name LIMIT 10", tenantID, agentID)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			counts := make([]logNameCount, 0, 10)
			for rows.Next() {
				var entry logNameCount
				if err := rows.Scan(&entry.Name, &entry.Count); err != nil {
					return nil, err
				}
				counts = append(counts, entry)
			}
			return counts, rows.Err()
		}
		for _, group := range []struct {
			field string
			out   *[]logNameCount
		}{
			{"COALESCE(log_source, 'unknown')", &out.TopSources},
			{"a.hostname", &out.TopHosts},
		} {
			*group.out, err = top(group.field)
			if err != nil {
				return err
			}
		}
		out.TopUsers = []logNameCount{}
		if c.GetString("role") != "viewer" {
			out.TopUsers, err = top("COALESCE(parsed_fields->>'user', parsed_fields->>'target_user', parsed_fields->>'subject_user')")
		}
		return err
	})
	if err != nil {
		slog.Error("could not load live log statistics", "agent_id", agentID, "err", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "stored log statistics are temporarily unavailable"})
		return
	}
	c.JSON(http.StatusOK, out)
}

// ExplainLogEntry calls the LLM to explain a single log line.
// POST /api/ai/explain-log
func ExplainLogEntry(c *gin.Context) {
	var body struct {
		Message string         `json:"message"`
		Source  string         `json:"source"`
		Fields  map[string]any `json:"fields"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	prompt := fmt.Sprintf(`You are a security analyst assistant. Analyze this log entry and respond with exactly three short bullet points:
• What happened (1 sentence)
• Why it may be suspicious (1 sentence)
• Recommended action (1 sentence)

Source: %s
Raw Message: %s
Parsed Fields: %v

Be direct and concise. No intro, no header, just the three bullet points.`,
		body.Source, body.Message, body.Fields)

	explanation, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"explanation": "No LLM provider configured — connect an AI provider in Settings → AI → Models to explain live log lines."})
		return
	}
	c.JSON(200, gin.H{"explanation": explanation})
}

// SummarizeLogs summarizes the last N log entries from the stream.
// POST /api/ai/summarize-logs
func SummarizeLogs(c *gin.Context) {
	var body struct {
		Messages []string `json:"messages"` // up to 100 log messages
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if len(body.Messages) == 0 {
		c.JSON(400, gin.H{"error": "no messages provided"})
		return
	}
	if len(body.Messages) > 200 {
		body.Messages = body.Messages[:200]
	}

	sample := ""
	for i, m := range body.Messages {
		sample += fmt.Sprintf("[%d] %s\n", i+1, m)
	}

	prompt := fmt.Sprintf(`You are a SOC analyst. Summarize these %d log entries in 3-5 bullet points. Focus on:
- Key security events (auth failures, policy violations, suspicious processes)
- Patterns or anomalies
- Hosts and users involved
- Recommended analyst actions

Logs:
%s

Reply with concise bullet points only.`, len(body.Messages), sample)

	summary, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"summary": "No LLM provider configured — connect an AI provider in Settings → AI → Models to summarize live log streams."})
		return
	}
	c.JSON(200, gin.H{"summary": summary})
}
