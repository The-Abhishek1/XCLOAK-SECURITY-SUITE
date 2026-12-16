package api

import (
	"errors"
	"strings"
	"testing"
)

func TestParseIngestBody(t *testing.T) {
	longMessage := strings.Repeat("a", 70<<10)
	for _, tc := range []struct {
		name, contentType, body string
		want                    int
		invalid                 bool
	}{
		{"object", "application/json", `{"message":"ready"}`, 1, false},
		{"array", "application/json", `[{"message":"one"}, {"message":"two"}]`, 2, false},
		{"formatted object", "", "{\n \"data\": {\n \"value\":2\n }\n}", 1, false},
		{"multiline detection", "", "{}\n  {}\n", 2, false},
		{"large NDJSON message", "application/x-ndjson", "{\"message\":\"" + longMessage + "\"}\n{}\n", 2, false},
		{"large text message", "text/plain", longMessage + "\r\nnext\n", 2, false},
		{"invalid object", "application/json", "{next}", 0, true},
		{"trailing content", "application/json", "[{}] {}", 0, true},
		{"invalid array entry", "application/json", "[{}, false]", 0, true},
		{"trailing comma", "application/json", "[{},]", 0, true},
		{"invalid NDJSON line", "application/x-ndjson", "{}\nstatus\n{}", 0, true},
		{"empty array", "application/json", "[]", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseIngestBody([]byte(tc.body), tc.contentType)
			if (err != nil) != tc.invalid || len(got) != tc.want {
				t.Fatalf("got %d events and error %v, want %d events and invalid=%t", len(got), err, tc.want, tc.invalid)
			}
		})
	}

	for _, contentType := range []string{"text/plain", "application/json", "application/x-ndjson"} {
		t.Run("event limit "+contentType, func(t *testing.T) {
			body := strings.Repeat("{}\n", maxEventsPerRequest+1)
			if contentType == "application/json" {
				body = "[" + strings.Repeat("{},", maxEventsPerRequest) + "{}]"
			}
			got, err := parseIngestBody([]byte(body), contentType)
			if !errors.Is(err, errTooManyLogEvents) || len(got) != 0 {
				t.Fatalf("got %d events and error %v for oversized batch", len(got), err)
			}
		})
	}
}
