package services

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestRawESQueryKeepsOriginalPredicate(t *testing.T) {
	testCases := []string{
		`{"match_all":{}}`,
		`{"term":{"log_source":"qa-auth"}}`,
		`{"bool":{"should":[{"term":{"log_source":"qa-auth"}}],"minimum_should_match":1,"filter":{"term":{"agent_id":12}}}}`,
	}
	for _, source := range testCases {
		t.Run(source, func(t *testing.T) {
			raw := json.RawMessage(`{"query":` + source + `,"from":9990,"size":100,"aggs":{"sources":{"terms":{"field":"log_source"}}}}`)
			body, err := prepareRawESQuery(37, raw)
			if err != nil {
				t.Fatal(err)
			}
			scope := body["query"].(map[string]any)["bool"].(map[string]any)
			var expected map[string]any
			if err := json.Unmarshal([]byte(source), &expected); err != nil {
				t.Fatal(err)
			}
			if got := scope["must"].([]any)[0]; !reflect.DeepEqual(got, expected) {
				t.Fatalf("query predicate changed: got %#v, want %#v", got, expected)
			}
			term := scope["filter"].([]any)[0].(map[string]any)["term"].(map[string]any)
			if term["tenant_id"] != 37 || body["size"] != 10 || body["timeout"] != "5s" || body["aggs"] == nil {
				t.Fatalf("unexpected scoped request: %#v", body)
			}
		})
	}
}

func TestRawESQueryValidatesDraftShape(t *testing.T) {
	for _, body := range []string{`null`, `[]`, `{"query":null}`, `{"size":-1}`, `{"size":1.5}`, `{"from":10000}`} {
		if _, err := prepareRawESQuery(37, json.RawMessage(body)); !errors.Is(err, ErrESInvalidQuery) {
			t.Errorf("draft %s: expected an invalid query error, got %v", body, err)
		}
	}
	body, err := prepareRawESQuery(37, json.RawMessage(`{"size":0}`))
	if err != nil || body["size"] != 0 {
		t.Fatalf("aggregation-only query: %#v, %v", body, err)
	}
}
