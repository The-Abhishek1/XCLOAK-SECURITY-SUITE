package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSigmaReplayRejectsInvalidInputs(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/replay", PostSigmaReplay)
	for _, body := range []string{
		`{"rule_id": -1}`,
		`{"hours": 169}`,
		`{"rule_id": 2, "samples": []}`,
		`{"samples": [{"message": "maintenance finished", "expected_match": false}]}`,
		`{"rule_id": 2, "samples": [{"message": "maintenance finished"}]}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/replay", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		result := httptest.NewRecorder()
		router.ServeHTTP(result, req)
		if result.Code != http.StatusBadRequest {
			t.Errorf("replay returned %d for %s, want 400", result.Code, body)
		}
	}
}
