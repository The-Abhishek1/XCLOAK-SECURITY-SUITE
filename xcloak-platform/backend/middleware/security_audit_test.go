package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
)

func TestRequireAuthOrCIToken_ConstantTimeValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("accepts_matching_token", func(t *testing.T) {
		t.Setenv("AGENT_RELEASE_CI_TOKEN", "super-secret-ci-token-1234567890")
		r := gin.New()
		r.POST("/publish", RequireAuthOrCIToken(), func(c *gin.Context) {
			if isAdmin, _ := c.Get("is_platform_admin"); isAdmin != true {
				c.Status(http.StatusForbidden)
				return
			}
			c.Status(http.StatusOK)
		})

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/publish", nil)
		req.Header.Set("X-Release-Token", "super-secret-ci-token-1234567890")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("matching CI token: got %d, want 200", w.Code)
		}
	})

	t.Run("rejects_wrong_token_and_unset_env", func(t *testing.T) {
		t.Setenv("AGENT_RELEASE_CI_TOKEN", "super-secret-ci-token-1234567890")
		r := gin.New()
		r.POST("/publish", RequireAuthOrCIToken(), func(c *gin.Context) {
			c.Status(http.StatusOK)
		})

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/publish", nil)
		req.Header.Set("X-Release-Token", "wrong-token")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong CI token: got %d, want 401", w.Code)
		}

		t.Setenv("AGENT_RELEASE_CI_TOKEN", "")
		w2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodPost, "/publish", nil)
		req2.Header.Set("X-Release-Token", "")
		r.ServeHTTP(w2, req2)
		if w2.Code != http.StatusUnauthorized {
			t.Fatalf("unset CI token env: got %d, want 401", w2.Code)
		}
	})
}

func TestRequireAuth_DemoTokenGatedByDemoModeEnv(t *testing.T) {
	demoToken, err := auth.GenerateDemoJWT()
	if err != nil {
		t.Fatalf("GenerateDemoJWT: %v", err)
	}

	t.Setenv("DEMO_MODE", "")
	t.Setenv("DEMO_ONLY", "")
	if w := runRequireAuth("Bearer " + demoToken); w.Code != http.StatusUnauthorized {
		t.Fatalf("demo token without DEMO_MODE: got %d, want 401", w.Code)
	}

	t.Setenv("DEMO_MODE", "true")
	if w := runRequireAuth("Bearer " + demoToken); w.Code != http.StatusOK {
		t.Fatalf("demo token with DEMO_MODE=true: got %d, want 200", w.Code)
	}
}

func TestRateLimitMember_UniqueSameNanosecond(t *testing.T) {
	ts := time.Now().UnixNano()
	seen := make(map[string]struct{}, 100)
	for i := 0; i < 100; i++ {
		m := newRateLimitMember(ts)
		if _, dup := seen[m]; dup {
			t.Fatalf("duplicate rate-limit member generated for identical timestamp: %s", m)
		}
		seen[m] = struct{}{}
	}
}
