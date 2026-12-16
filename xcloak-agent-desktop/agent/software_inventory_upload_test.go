package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSoftwareInventoryUploadRequiresPersistedReceipt(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := SaveToken("fixture-software-agent"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, message, flag string
		payload             any
	}{
		{serviceSnapshotUpload, "Services Received", "snapshot_saved", []any{}},
		{driverSnapshotUpload, "Drivers Received", "snapshot_saved", []any{}},
		{startupSurveyUpload, "Startup Items Received", "survey_saved", map[string]any{"sources": []any{}}},
		{scheduledTaskSurveyUpload, "Scheduled Tasks Received", "survey_saved", map[string]any{"sources": []any{}}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			for _, saved := range []bool{false, true} {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodPost || r.URL.RequestURI() != tc.path ||
						r.Header.Get("Authorization") != "Bearer fixture-software-agent" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					var body json.RawMessage
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || string(body) == "null" {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					fmt.Fprintf(w, `{"message":%q,%q:%t}`, tc.message, tc.flag, saved)
				}))
				t.Setenv("SERVER_URL", server.URL)
				err := uploadInventory(tc.path, tc.payload)
				server.Close()
				if saved && err != nil || !saved && !errors.Is(err, errCollectorUpload) {
					t.Fatalf("persisted=%t: %v", saved, err)
				}
			}
		})
	}
}
