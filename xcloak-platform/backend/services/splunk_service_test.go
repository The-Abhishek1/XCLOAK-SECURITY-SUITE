package services

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type splunkFixtureTransport func(*http.Request) (*http.Response, error)

func (f splunkFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestSplunkRequiresHECAcceptance(t *testing.T) {
	target, err := splunkConfig(map[string]any{
		"url":   "https://hec.example.test:8088/services/collector/event/",
		"token": "test-only", "index": "security",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		status    int
		response  string
		success   bool
		transient bool
	}{
		{"accepted", 200, `{"text":"Success","code":0}`, true, false},
		{"rejected in body", 200, `{"text":"bad token","code":4}`, false, false},
		{"proxy page", 200, "<html>OK</html>", false, false},
		{"missing receipt", 200, `{}`, false, false},
		{"redirect", 302, "", false, false},
		{"busy", 503, `{"code":9}`, false, true},
		{"throttled", 429, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{
				CheckRedirect: splunkHTTPClient.CheckRedirect,
				Transport: splunkFixtureTransport(func(req *http.Request) (*http.Response, error) {
					if req.Method != http.MethodPost || req.URL.Path != "/services/collector/event" ||
						req.Header.Get("Authorization") != "Splunk test-only" {
						t.Fatalf("incorrect HEC request for %s", tc.name)
					}
					headers := make(http.Header)
					if tc.status == 302 {
						headers.Set("Location", "https://redirect.example.test/unexpected")
					}
					return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.response)), Header: headers}, nil
				}),
			}
			result, transient := sendSplunkRequest(context.Background(), client, target, []byte(`{"event":"fixture"}`))
			if result.Success != tc.success || transient != tc.transient || result.StatusCode != tc.status {
				t.Fatalf("result %+v retry=%v", result, transient)
			}
		})
	}
}
