package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"xcloak-platform/services"
)

func elasticQueryAllowed(c *gin.Context) bool {
	role := c.GetString("role")
	_, tenantSet := c.Get("tenant_id")
	return role != "" && role != "viewer" && tenantSet && tenantIDFromContext(c) > 0
}

func requireElasticQueryAccess(c *gin.Context) bool {
	if elasticQueryAllowed(c) {
		return true
	}
	c.JSON(http.StatusForbidden, gin.H{"error": "Raw Elasticsearch queries require analyst access. Viewers can use Log Search."})
	return false
}

func elasticQueryError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrESInvalidQuery):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, services.ErrESIndexMissing):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusBadGateway, gin.H{"error": "Elasticsearch could not complete the request"})
	}
}

// ElasticQueryHandler runs an index-local query for the authenticated tenant.
func ElasticQueryHandler(c *gin.Context) {
	if !requireElasticQueryAccess(c) {
		return
	}
	if !services.ElasticsearchEnabled() {
		c.JSON(503, gin.H{"error": "Elasticsearch is not configured on this server (set ELASTICSEARCH_URL)"})
		return
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	var body struct {
		Index string          `json:"index"`
		DSL   json.RawMessage `json:"dsl"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || len(body.DSL) == 0 {
		c.JSON(400, gin.H{"error": "body must contain 'index' (optional string) and 'dsl' (ES Query DSL object)"})
		return
	}
	tenantID := tenantIDFromContext(c)
	if body.Index == "" {
		body.Index = services.ElasticTenantIndices(tenantID)[0]
	}
	result, err := services.ExecuteRawQuery(c.Request.Context(), tenantID, body.Index, body.DSL)
	if err != nil {
		elasticQueryError(c, err)
		return
	}
	c.JSON(200, result)
}

// ElasticIndicesHandler lists the tenant's log and alert index metadata.
func ElasticIndicesHandler(c *gin.Context) {
	if !requireElasticQueryAccess(c) {
		return
	}
	if !services.ElasticsearchEnabled() {
		c.JSON(503, gin.H{"error": "Elasticsearch not configured"})
		return
	}
	meta, err := services.ListESIndexMeta(tenantIDFromContext(c))
	if err != nil {
		elasticQueryError(c, err)
		return
	}
	c.JSON(200, gin.H{"indices": meta})
}

// ElasticMappingsHandler returns mappings for a tenant index.
func ElasticMappingsHandler(c *gin.Context) {
	if !requireElasticQueryAccess(c) {
		return
	}
	if !services.ElasticsearchEnabled() {
		c.JSON(503, gin.H{"error": "Elasticsearch not configured"})
		return
	}
	index := c.Param("index")
	if !slices.Contains(services.ElasticTenantIndices(tenantIDFromContext(c)), index) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "index is outside the tenant scope"})
		return
	}
	mappings, err := services.GetESMappings(index)
	if err != nil {
		elasticQueryError(c, err)
		return
	}
	c.Data(200, "application/json", mappings)
}

// ElasticHealthHandler reports connection state and console access.
func ElasticHealthHandler(c *gin.Context) {
	allowed := elasticQueryAllowed(c)
	if !services.ElasticsearchEnabled() {
		c.JSON(200, gin.H{"status": "not_configured", "enabled": false, "query_allowed": allowed})
		return
	}
	if !allowed {
		c.JSON(200, gin.H{"status": "restricted", "enabled": true, "query_allowed": false})
		return
	}
	health, err := services.ESClusterHealth()
	var result struct {
		Name   string `json:"cluster_name"`
		Status string `json:"status"`
		Nodes  int    `json:"number_of_nodes"`
	}
	if err != nil || json.Unmarshal(health, &result) != nil || result.Status == "" {
		c.JSON(200, gin.H{"status": "unavailable", "enabled": true, "query_allowed": true})
		return
	}
	c.JSON(200, gin.H{"cluster_name": result.Name, "status": result.Status, "number_of_nodes": result.Nodes,
		"enabled": true, "query_allowed": true})
}

// ElasticExplainHandler — POST /api/elastic/explain
// Body: { "index": "...", "dsl": { ...ES Query DSL... } }
// Returns a structured analysis of the DSL: parsed_query, execution_plan,
// scoring, analyzer, optimizations[], cost_estimate.
func ElasticExplainHandler(c *gin.Context) {
	if !requireElasticQueryAccess(c) {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	var body struct {
		Index string          `json:"index"`
		DSL   json.RawMessage `json:"dsl"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || len(body.DSL) == 0 {
		c.JSON(400, gin.H{"error": "body must contain 'dsl' (ES Query DSL object)"})
		return
	}

	var dslObj map[string]interface{}
	if err := json.Unmarshal(body.DSL, &dslObj); err != nil || dslObj == nil {
		c.JSON(400, gin.H{"error": "dsl must be a valid JSON object"})
		return
	}

	prompt := fmt.Sprintf(`You are an Elasticsearch expert. Analyze this ES Query DSL and return a JSON object with exactly these keys:

{
  "parsed_query":    <echo back the query clause as an object, or null>,
  "execution_plan":  <string: how ES would execute this — which phases, filters before scorers, etc.>,
  "scoring":         <string: how documents are scored — BM25, constant_score, etc.>,
  "analyzer":        <string: which analyzer applies to text fields, if any>,
  "optimizations":   <array of strings: 2-4 concrete optimizations the analyst could apply>,
  "cost_estimate":   { "docs_scanned": <string>, "shards_queried": <string>, "estimated_ms": <string> }
}

DSL: %s

Return ONLY the raw JSON object. No markdown, no explanation text outside the JSON.`, string(body.DSL))

	raw, err := services.CallLLM(prompt)
	if err != nil {
		// Static fallback
		c.JSON(200, gin.H{
			"parsed_query":   dslObj["query"],
			"source":         "static",
			"execution_plan": "Elasticsearch will evaluate the query clause first, then apply any aggregations. Filter context clauses skip scoring and use the bitset cache.",
			"scoring":        "BM25 (default). Use constant_score with filter for non-relevance queries to skip scoring overhead.",
			"analyzer":       "standard (default). Text fields use standard analyzer unless the mapping specifies otherwise.",
			"optimizations":  []string{"Wrap non-scoring clauses in filter context", "Add date range filter to limit scanned docs", "Use keyword fields for exact match instead of text", "Reduce size if aggregations are the goal"},
			"cost_estimate":  gin.H{"docs_scanned": "unknown", "shards_queried": "unknown", "estimated_ms": "unknown"},
		})
		return
	}

	// Strip markdown fences if LLM wrapped the JSON
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "```json")
	raw = strings.TrimPrefix(raw, "```")
	raw = strings.TrimSuffix(raw, "```")
	raw = strings.TrimSpace(raw)

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &result); err != nil || result == nil {
		// LLM returned non-JSON — wrap the text into execution_plan
		c.JSON(200, gin.H{
			"parsed_query":   dslObj["query"],
			"source":         "ai",
			"execution_plan": raw,
			"scoring":        "",
			"analyzer":       "",
			"optimizations":  []string{},
			"cost_estimate":  nil,
		})
		return
	}
	result["source"] = "ai"
	c.JSON(200, result)
}

// ElasticAIQueryHandler — POST /api/ai/es-query
// Body: { "prompt": "natural language description" }
// Returns: { "dsl": {...ES DSL...}, "explanation": "..." }
func ElasticAIQueryHandler(c *gin.Context) {
	if !requireElasticQueryAccess(c) {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	var body struct {
		Prompt string `json:"prompt"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Prompt) == "" {
		c.JSON(400, gin.H{"error": "prompt required"})
		return
	}

	genPrompt := fmt.Sprintf(`You are an Elasticsearch DSL expert for a SIEM platform. Convert the following natural language request into a valid Elasticsearch Query DSL JSON object.

XCloak log index fields:
- log_message (text): raw log line
- log_source (keyword): e.g. "ssh", "nginx", "syslog", "winlogbeat"
- collected_at (date): ingest timestamp
- agent_id (long): numeric agent ID
- parsed_fields (object with keyword sub-fields): user, target_user, src_ip, dst_ip, src_port, dst_port, hostname, process, pid, event_id, auth_result, bytes, method, url, domain, logon_type

Request: %s

Return a JSON object with two top-level keys:
{
  "dsl": { ...Elasticsearch Query DSL... },
  "explanation": "one sentence describing what this query finds"
}

The dsl should be a complete, runnable ES DSL body (query, aggs, sort, size as needed).
Return ONLY the raw JSON. No markdown fences. No text outside the JSON.`, body.Prompt)

	raw, err := services.CallLLM(genPrompt)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"query":       map[string]interface{}{"query": map[string]interface{}{"match_all": map[string]interface{}{}}},
			"explanation": "No LLM provider configured — connect an AI provider in Settings → AI → Models to generate custom Elasticsearch DSL queries from natural language.",
		})
		return
	}

	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "```json")
	raw = strings.TrimPrefix(raw, "```")
	raw = strings.TrimSuffix(raw, "```")
	raw = strings.TrimSpace(raw)

	var result map[string]any
	if err := json.Unmarshal([]byte(raw), &result); err != nil || result == nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "AI returned invalid query JSON"})
		return
	}
	if value, wrapped := result["dsl"]; wrapped {
		if _, ok := value.(map[string]any); !ok {
			c.JSON(http.StatusBadGateway, gin.H{"error": "AI returned an invalid DSL object"})
			return
		}
		c.JSON(200, result)
		return
	}
	c.JSON(200, gin.H{"dsl": result, "explanation": ""})
}
