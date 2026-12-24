package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/services"
)

// SearchLogs — GET /api/logs/search
// Query params:
//
//	q        — KQL-lite query string  (field:value, "phrase", bare word)
//	agent_id — filter by agent
//	from     — ISO-8601 start
//	to       — ISO-8601 end
//	severity — exact severity filter
//	source   — log_source ILIKE filter
//	page     — 0-based page number (default 0)
//	limit    — page size (default 200, max 1000)
func SearchLogsHandler(c *gin.Context) {
	p, err := buildSearchParams(c)
	if err != nil {
		writeLogSearchError(c, err)
		return
	}
	if result, ok := searchLogResults(c, p); ok {
		c.JSON(200, result)
	}
}

func searchLogResults(c *gin.Context, p services.LogSearchParams) (*services.LogSearchResult, bool) {
	p.Context = c.Request.Context()
	p.Viewer = p.Viewer || c.GetString("role") == "viewer"
	c.Header("Cache-Control", "private, no-store")
	result, err := services.SearchLogs(p)
	if err != nil {
		writeLogSearchError(c, err)
		return nil, false
	}
	return result, true
}

func writeLogSearchError(c *gin.Context, err error) {
	if errors.Is(err, services.ErrInvalidLogQuery) {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	slog.Error("log search request failed", "tenant_id", tenantIDFromContext(c), "request_id", c.GetString("request_id"))
	c.JSON(500, gin.H{"error": "unable to complete log search"})
}

// ExportLogs uses the same query, tenant and viewer field masking as search.
func ExportLogs(c *gin.Context) {
	p, err := buildSearchParams(c)
	if err != nil {
		writeLogSearchError(c, err)
		return
	}
	format := c.DefaultQuery("format", "csv")
	contentTypes := map[string]string{"csv": "text/csv", "json": "application/json", "ndjson": "application/x-ndjson", "snapshot": "application/json"}
	contentType, ok := contentTypes[format]
	if !ok {
		c.JSON(400, gin.H{"error": "unsupported log export format"})
		return
	}
	p.Limit, p.Page = 1000, 0
	result, ok := searchLogResults(c, p)
	if !ok {
		return
	}
	data, err := services.EncodeLogExport(format, result, p.Query)
	if err != nil {
		writeLogSearchError(c, err)
		return
	}
	extension := format
	if format == "snapshot" {
		extension = "json"
	}
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="logs-%s.%s"`, time.Now().UTC().Format("20060102-150405"), extension))
	c.Header("X-Total-Matches", strconv.Itoa(result.Total))
	c.Header("X-Exported-Count", strconv.Itoa(len(result.Logs)))
	c.Header("Cache-Control", "private, no-store")
	c.Data(200, contentType, data)
}

// GetLogStats — GET /api/logs/stats
func GetLogStats(c *gin.Context) {
	stats, err := services.GetLogStats(tenantIDFromContext(c))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, stats)
}

// GetSavedLogSearches — GET /api/logs/searches
func GetSavedLogSearches(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	searches, err := services.GetSavedLogSearches(tenantIDFromContext(c), c.GetString("role") == "viewer")
	if err != nil {
		writeLogSearchError(c, err)
		return
	}
	c.JSON(200, searches)
}

// SaveLogSearch — POST /api/logs/searches
func SaveLogSearch(c *gin.Context) {
	var body services.SavedLogSearch
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Name) == "" || len(body.Name) > 200 {
		c.JSON(400, gin.H{"error": "enter a search name up to 200 bytes"})
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.TimeRange == "" {
		body.TimeRange = "24h"
	}
	if !validLogRange(body.TimeRange) || services.ValidateLogQuery(body.Query) != nil {
		c.JSON(400, gin.H{"error": "invalid saved query or time range"})
		return
	}
	if body.SharedWithViewers {
		if err := services.ValidateSharedLogQuery(body.Query); err != nil {
			writeLogSearchError(c, err)
			return
		}
	}
	var filters savedLogFilters
	if len(body.Filters) > 0 && (json.Unmarshal(body.Filters, &filters) != nil || filters.AgentID < 0 || len(filters.Source) > 100) {
		c.JSON(400, gin.H{"error": "invalid saved search filters"})
		return
	}
	body.Filters, _ = json.Marshal(filters) // #nosec G104 -- error is intentionally ignored at this call site
	username, _ := c.Get("username")
	body.CreatedBy = fmt.Sprintf("%v", username)

	saved, err := services.SaveLogSearch(body, tenantIDFromContext(c))
	if err != nil {
		writeLogSearchError(c, err)
		return
	}
	c.JSON(201, saved)
}

func SetSavedLogSearchVisibility(c *gin.Context) {
	var body struct {
		Shared *bool `json:"shared_with_viewers"`
	}
	id, err := strconv.ParseInt(c.Param("id"), 10, 32)
	if err != nil || id < 1 || c.ShouldBindJSON(&body) != nil || body.Shared == nil {
		c.JSON(400, gin.H{"error": "provide a saved search id and viewer visibility"})
		return
	}
	search, err := services.SetSavedLogSearchVisibility(c.Request.Context(), tenantIDFromContext(c), int(id), *body.Shared)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "search not found"})
		return
	}
	if err != nil {
		writeLogSearchError(c, err)
		return
	}
	c.Header("Cache-Control", "private, no-store")
	c.JSON(200, search)
}

// DeleteSavedLogSearch — DELETE /api/logs/searches/:id
func DeleteSavedLogSearch(c *gin.Context) {
	if err := services.DeleteSavedLogSearch(c.Param("id"), tenantIDFromContext(c)); err != nil {
		c.JSON(404, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"message": "deleted"})
}

// RunSavedLogSearch — POST /api/logs/searches/:id/run
func RunSavedLogSearch(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	id := c.Param("id")
	tenantID := tenantIDFromContext(c)
	if number, err := strconv.ParseInt(id, 10, 32); err != nil || number < 1 {
		c.JSON(400, gin.H{"error": "invalid saved search id"})
		return
	}
	found, err := services.GetSavedLogSearchByID(id, tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(404, gin.H{"error": "search not found"})
		return
	}
	if err != nil {
		writeLogSearchError(c, err)
		return
	}
	if c.GetString("role") == "viewer" && (!found.SharedWithViewers || services.ValidateSharedLogQuery(found.Query) != nil) {
		c.JSON(404, gin.H{"error": "search not found"})
		return
	}

	p := expandTimeRange(found.TimeRange, tenantID)
	p.Query, p.Viewer = found.Query, found.SharedWithViewers
	var filters savedLogFilters
	if len(found.Filters) > 0 && json.Unmarshal(found.Filters, &filters) != nil {
		c.JSON(422, gin.H{"error": "saved search filters are invalid"})
		return
	}
	p.AgentID, p.LogSource = filters.AgentID, filters.Source
	p.Limit = 100
	if raw := c.Query("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 1000 {
			c.JSON(400, gin.H{"error": "invalid page size"})
			return
		}
		p.Limit = limit
	}
	if result, ok := searchLogResults(c, p); ok {
		if err := services.IncrementSearchRunCount(found.ID, tenantID); err != nil {
			writeLogSearchError(c, err)
			return
		}
		c.JSON(200, result)
	}
}

// GetRetentionPolicy — GET /api/logs/retention
func GetRetentionPolicy(c *gin.Context) {
	days := services.GetRetentionDays(tenantIDFromContext(c))
	c.JSON(200, gin.H{"retention_days": days})
}

// SetRetentionPolicy — PUT /api/logs/retention
func SetRetentionPolicy(c *gin.Context) {
	var body struct {
		RetentionDays int `json:"retention_days"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid body"})
		return
	}
	if err := services.SetRetentionDays(tenantIDFromContext(c), body.RetentionDays); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	username, _ := c.Get("username")
	services.LogTenantEvent(tenantIDFromContext(c), "LOG_RETENTION_CHANGE",
		fmt.Sprintf("retention set to %d days", body.RetentionDays),
		fmt.Sprintf("%v", username))
	c.JSON(200, gin.H{"retention_days": body.RetentionDays})
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

type savedLogFilters struct {
	AgentID int    `json:"agent_id,omitempty"`
	Source  string `json:"source,omitempty"`
}

func validLogRange(value string) bool {
	switch value {
	case "5m", "15m", "1h", "6h", "24h", "today", "yesterday", "7d", "30d":
		return true
	}
	return false
}

func buildSearchParams(c *gin.Context) (services.LogSearchParams, error) {
	p := services.LogSearchParams{TenantID: tenantIDFromContext(c)}
	if rangeName := c.Query("range"); rangeName != "" {
		if !validLogRange(rangeName) {
			return p, fmt.Errorf("%w: unknown time range", services.ErrInvalidLogQuery)
		}
		if c.Query("from") == "" && c.Query("to") == "" {
			p = expandTimeRange(rangeName, p.TenantID)
		}
	}
	p.Query, p.Severity, p.LogSource = c.Query("q"), c.Query("severity"), c.Query("source")
	if len(p.LogSource) > 100 || len(p.Severity) > 30 || strings.ContainsRune(p.LogSource+p.Severity, 0) {
		return p, fmt.Errorf("%w: invalid source or severity filter", services.ErrInvalidLogQuery)
	}
	for key, value := range map[string]*int{"agent_id": &p.AgentID, "limit": &p.Limit, "page": &p.Page} {
		if raw := c.Query(key); raw != "" {
			number, err := strconv.ParseInt(raw, 10, 32)
			if err != nil || number < 0 {
				return p, fmt.Errorf("%w: invalid %s", services.ErrInvalidLogQuery, key)
			}
			*value = int(number)
		}
	}
	if raw := c.Query("snapshot_id"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id < 0 {
			return p, fmt.Errorf("%w: invalid snapshot_id", services.ErrInvalidLogQuery)
		}
		p.SnapshotID = &id
	}
	if raw := c.Query("metadata_only"); raw != "" {
		if raw != "1" {
			return p, fmt.Errorf("%w: invalid metadata_only option", services.ErrInvalidLogQuery)
		}
		p.Viewer = true
	}
	for key, value := range map[string]*time.Time{"from": &p.From, "to": &p.To} {
		if raw := c.Query(key); raw != "" {
			parsed, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				return p, fmt.Errorf("%w: %s must be an RFC3339 timestamp", services.ErrInvalidLogQuery, key)
			}
			*value = parsed.UTC()
		}
	}
	if p.To.IsZero() {
		p.To = time.Now().UTC()
	}
	if !p.From.IsZero() && !p.From.Before(p.To) {
		return p, fmt.Errorf("%w: start must precede the end", services.ErrInvalidLogQuery)
	}
	return p, nil
}

func expandTimeRange(r string, tenantID int) services.LogSearchParams {
	from, to := services.LogSearchRange(r, time.Now())
	return services.LogSearchParams{TenantID: tenantID, From: from, To: to}
}
