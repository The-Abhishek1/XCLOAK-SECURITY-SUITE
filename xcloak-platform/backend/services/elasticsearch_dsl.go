package services

import (
	"encoding/json"
	"errors"
	"fmt"
)

const (
	maxESResultSize = 1000
	maxESWindow     = 10000
)

var (
	ErrESInvalidQuery = errors.New("invalid Elasticsearch query")
	ErrESIndexMissing = errors.New("Elasticsearch index has no data yet")
)

func ElasticTenantIndices(tenantID int) []string {
	if tenantID <= 0 {
		return nil
	}
	return []string{fmt.Sprintf("xcloak-logs-%d", tenantID), fmt.Sprintf("xcloak-alerts-%d", tenantID)}
}

func prepareRawESQuery(tenantID int, raw json.RawMessage) (map[string]any, error) {
	var dsl map[string]any
	if err := json.Unmarshal(raw, &dsl); err != nil || dsl == nil {
		return nil, fmt.Errorf("%w: DSL must be a JSON object", ErrESInvalidQuery)
	}
	for key := range dsl {
		switch key {
		case "query", "aggs", "aggregations", "_source", "size", "from", "sort",
			"track_total_hits", "post_filter", "highlight", "track_scores", "min_score",
			"search_after", "fields", "docvalue_fields", "stored_fields":
		default:
			return nil, fmt.Errorf("%w: unsupported search option %q", ErrESInvalidQuery, key)
		}
	}
	if !isLocalESDSL(dsl) {
		return nil, fmt.Errorf("%w: only index-local, script-free queries and aggregations are supported", ErrESInvalidQuery)
	}

	size, ok := esIntegerOption(dsl, "size", 10)
	if !ok {
		return nil, fmt.Errorf("%w: size must be a non-negative whole number", ErrESInvalidQuery)
	}
	from, ok := esIntegerOption(dsl, "from", 0)
	if !ok || from >= maxESWindow {
		return nil, fmt.Errorf("%w: from must be a whole number between 0 and %d", ErrESInvalidQuery, maxESWindow-1)
	}
	dsl["size"] = min(min(size, maxESResultSize), maxESWindow-from)
	dsl["timeout"] = "5s"
	if _, ok := dsl["track_total_hits"]; !ok {
		dsl["track_total_hits"] = true
	}

	scoped := map[string]any{
		"filter": []any{map[string]any{"term": map[string]any{"tenant_id": tenantID}}},
	}
	if query, exists := dsl["query"]; exists {
		if q, ok := query.(map[string]any); !ok || len(q) == 0 {
			return nil, fmt.Errorf("%w: query must be a non-empty object", ErrESInvalidQuery)
		}
		scoped["must"] = []any{query}
	}
	dsl["query"] = map[string]any{"bool": scoped}
	return dsl, nil
}

func esIntegerOption(dsl map[string]any, name string, fallback int) (int, bool) {
	value, exists := dsl[name]
	if !exists {
		return fallback, true
	}
	number, ok := value.(float64)
	if !ok || number < 0 || number > 1<<31-1 || number != float64(int(number)) {
		return 0, false
	}
	return int(number), true
}

// Exclude query forms that read outside the selected index, execute scripts,
// or bypass the scope of the search. Query clauses remain unchanged otherwise.
func isLocalESDSL(value any) bool {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			switch key {
			case "script", "script_fields", "script_score", "scripted_metric", "runtime_mappings",
				"indexed_shape", "more_like_this", "percolate", "wrapper", "global", "significant_terms",
				"significant_text", "has_child", "has_parent":
				return false
			case "terms":
				if fields, ok := child.(map[string]any); ok {
					for _, field := range fields {
						if _, lookup := field.(map[string]any); lookup {
							return false
						}
					}
				}
			}
			if !isLocalESDSL(child) {
				return false
			}
		}
	case []any:
		for _, child := range node {
			if !isLocalESDSL(child) {
				return false
			}
		}
	}
	return true
}
