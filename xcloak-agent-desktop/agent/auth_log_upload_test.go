package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xcloak-agent-desktop/models"
)

func TestAuthLogReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"new", `{"message":"Logs Received","received":3,"stored":2,"duplicates":1}`, true},
		{"retry", `{"message":"Logs Received","received":3,"stored":0,"duplicates":3}`, true},
		{"legacy", `{"message":"Logs Received"}`, true},
		{"bad count", `{"message":"Logs Received","received":2,"stored":2,"duplicates":0}`, false},
		{"missing count", `{"message":"Logs Received","received":3,"stored":3}`, false},
		{"null counts", `{"message":"Logs Received","received":null,"stored":null,"duplicates":null}`, false},
		{"html", "<html>successful login</html>", false},
		{"long", `{"message":"Logs Received"}` + strings.Repeat(" ", 4096), false},
		{"trailing data", `{"message":"Logs Received"}{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkAuthLogReceipt(strings.NewReader(tc.body), 3); (err == nil) != tc.want {
				t.Fatalf("unexpected receipt validation result: %v", err)
			}
		})
	}
}

func TestAuthLogUploadUsesAgentCredentialAndReceipt(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	const token = "fixture-agent-token"
	if err := SaveToken(token); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/agents/logs" || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var logs []models.Log
		if err := json.NewDecoder(r.Body).Decode(&logs); err != nil || len(logs) != 1 || logs[0].EventUID == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch logs[0].LogMessage {
		case "retry":
			io.WriteString(w, `{"message":"Logs Received","received":1,"stored":0,"duplicates":1}`)
		case "invalid receipt":
			io.WriteString(w, "<html>proxy placeholder</html>")
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	t.Setenv("SERVER_URL", server.URL)
	log := models.Log{AgentID: 1, LogSource: "auth.log", EventUID: "linux-file-v1:" + strings.Repeat("a", 64)}
	for _, message := range []string{"retry", "invalid receipt", "server error"} {
		log.LogMessage = message
		if err := uploadAuthLogs([]models.Log{log}); (err == nil) != (message == "retry") {
			t.Fatalf("unexpected upload result for %q: %v", message, err)
		}
	}
}
