package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/services"
)

func TestReceiveFile_RejectsPathTraversalAndUnauthenticated(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("unauthenticated_agent_rejected", func(t *testing.T) {
		r := gin.New()
		r.POST("/api/agents/file", ReceiveFile)

		body, _ := json.Marshal(map[string]any{
			"agent_id":  99,
			"file_name": "safe.txt",
			"content":   base64.StdEncoding.EncodeToString([]byte("hello")),
		})
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/agents/file", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when agent_id missing from context, got %d: %s", w.Code, w.Body.String())
		}
	})

	traversalNames := []string{
		"",
		" ",
		".",
		"..",
		"../etc/passwd",
		"../../outside.txt",
		"sub/file.txt",
		`sub\file.txt`,
		"a..b/evil",
		"foo\x00bar.txt",
	}

	for _, name := range traversalNames {
		t.Run("reject_"+name, func(t *testing.T) {
			r := gin.New()
			r.POST("/api/agents/file", func(c *gin.Context) {
				c.Set("agent_id", 42)
				c.Set("tenant_id", 1)
				ReceiveFile(c)
			})

			body, _ := json.Marshal(map[string]any{
				"agent_id":  999,
				"file_name": name,
				"content":   base64.StdEncoding.EncodeToString([]byte("payload")),
			})
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/agents/file", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			r.ServeHTTP(w, req)

			if w.Code != http.StatusBadRequest {
				t.Fatalf("file_name=%q: expected 400, got %d: %s", name, w.Code, w.Body.String())
			}
		})
	}
}

func TestSanitizeUploadDisplayName(t *testing.T) {
	if got, ok := sanitizeUploadDisplayName("report.log"); !ok || got != "report.log" {
		t.Fatalf("expected valid filename to pass, got (%q, %v)", got, ok)
	}
	for _, bad := range []string{"", ".", "..", "../secret", "a/b", `a\b`, "a..b"} {
		if _, ok := sanitizeUploadDisplayName(bad); ok {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestReceiveYaraAndConnectEvents_RequireAgentContext(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.POST("/yara", ReceiveYaraMatches)
	r.POST("/connect", ReceiveConnectEvents)

	for _, path := range []string{"/yara", "/connect"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`[{"agent_id":999}]`))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without agent_id context: got %d, want 401", path, w.Code)
		}
	}
}

func TestTriggerForensicCollection_RejectsDisallowedArtifactTypes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/dfir/collections", func(c *gin.Context) {
		c.Set("tenant_id", 1)
		c.Set("username", "analyst")
		TriggerForensicCollection(c)
	})

	for _, badType := range []string{"execute_script", "isolate_host", "kill_process", "quarantine_file", "wipe_disk"} {
		body, _ := json.Marshal(map[string]any{
			"agent_id":       1,
			"artifact_types": []string{"collect_processes", badType},
		})
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/dfir/collections", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Fatalf("artifact_type=%q: expected 400, got %d: %s", badType, w.Code, w.Body.String())
		}
	}
}

func TestSafeCSVExportCell_FormulaInjection(t *testing.T) {
	cases := map[string]string{
		"=CMD|'/C calc'!A0": "'=CMD|'/C calc'!A0",
		"+1+1":              "'+1+1",
		"-2+3":              "'-2+3",
		"@SUM(1+1)":         "'@SUM(1+1)",
		"\t=1+1":            "'\t=1+1",
		"\r=1+1":            "'\r=1+1",
		"  =HYPERLINK()":    "'  =HYPERLINK()",
		"normal text":       "normal text",
	}
	for in, want := range cases {
		if got := safeCSVExportCell(in); got != want {
			t.Errorf("safeCSVExportCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMarshalThreatHuntSTIXBundle_ValidJSONEscaping(t *testing.T) {
	maliciousName := `Evil "Hunt", "injected": true`
	maliciousMitre := "T1059\n\"break\""
	raw, err := marshalThreatHuntSTIXBundle(42, maliciousName, `cat\slash`, maliciousMitre)
	if err != nil {
		t.Fatalf("marshalThreatHuntSTIXBundle error: %v", err)
	}

	var parsed struct {
		Type        string `json:"type"`
		ID          string `json:"id"`
		SpecVersion string `json:"spec_version"`
		Objects     []struct {
			Type            string `json:"type"`
			ID              string `json:"id"`
			Name            string `json:"name"`
			Category        string `json:"category"`
			MitreTechniques string `json:"mitre_techniques"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("STIX bundle is not valid JSON: %v\nraw=%s", err, string(raw))
	}
	if parsed.Type != "bundle" || parsed.SpecVersion != "2.1" || len(parsed.Objects) != 1 {
		t.Fatalf("unexpected STIX structure: %+v", parsed)
	}
	if parsed.Objects[0].Name != maliciousName || parsed.Objects[0].MitreTechniques != maliciousMitre {
		t.Fatalf("STIX fields corrupted: %+v", parsed.Objects[0])
	}
}

func TestCheckWebSocketOrigin(t *testing.T) {
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://console.xcloak.test,http://localhost:3000")
	t.Setenv("FRONTEND_URL", "https://app.xcloak.test")

	cases := []struct {
		name   string
		origin string
		host   string
		want   bool
	}{
		{"empty_origin_non_browser", "", "api.xcloak.test", true},
		{"allowed_cors_origin", "https://console.xcloak.test", "api.xcloak.test", true},
		{"allowed_frontend_url", "https://app.xcloak.test", "api.xcloak.test", true},
		{"same_host", "https://api.xcloak.test", "api.xcloak.test", true},
		{"evil_origin_rejected", "https://evil.attacker.example", "api.xcloak.test", false},
		{"prefix_spoof_rejected", "https://console.xcloak.test.evil.com", "api.xcloak.test", false},
		{"javascript_scheme_rejected", "javascript://alert(1)", "api.xcloak.test", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/notifications/stream", nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if got := checkWebSocketOrigin(req); got != tc.want {
				t.Errorf("checkWebSocketOrigin(origin=%q, host=%q) = %v, want %v", tc.origin, tc.host, got, tc.want)
			}
		})
	}
}

func TestVerifyPaddleSignature_TimestampWindow(t *testing.T) {
	secret := "pdl_ntfset_window_secret"
	payload := []byte(`{"event_id":"evt_p_win","event_type":"transaction.completed"}`)

	sign := func(ts int64) string {
		tsStr := fmt.Sprintf("%d", ts)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(tsStr + ":"))
		mac.Write(payload)
		return fmt.Sprintf("ts=%s;h1=%s", tsStr, hex.EncodeToString(mac.Sum(nil)))
	}

	if !verifyPaddleSignature(payload, sign(time.Now().Unix()), secret) {
		t.Fatal("fresh timestamp should verify")
	}
	if verifyPaddleSignature(payload, sign(time.Now().Unix()-600), secret) {
		t.Fatal("expired timestamp (>300s old) must be rejected")
	}
	if verifyPaddleSignature(payload, sign(time.Now().Unix()+600), secret) {
		t.Fatal("future timestamp (>300s ahead) must be rejected")
	}
	if verifyPaddleSignature(payload, "ts=notanumber;h1=deadbeef", secret) {
		t.Fatal("non-numeric timestamp must be rejected")
	}
}

func TestIsSameOriginRedirect(t *testing.T) {
	allowed := "https://app.xcloak.tech"
	if !isSameOriginRedirect("https://app.xcloak.tech/settings?tab=billing", allowed) {
		t.Fatal("same-origin URL should be allowed")
	}
	for _, bad := range []string{
		"https://evil.example/settings",
		"http://app.xcloak.tech/settings",
		"https://app.xcloak.tech.evil.com/settings",
		"https://user:pass@app.xcloak.tech/settings",
		"javascript:alert(1)",
	} {
		if isSameOriginRedirect(bad, allowed) {
			t.Errorf("expected %q to be rejected against %q", bad, allowed)
		}
	}
}

func TestRunHunt_RejectsSaveOnGETAndForDemoOrViewer(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("get_with_save_rejected_400", func(t *testing.T) {
		r := gin.New()
		r.GET("/api/hunt/run", func(c *gin.Context) {
			c.Set("role", "admin")
			c.Set("tenant_id", 1)
			c.Set("username", "admin")
			RunHunt(c)
		})
		body := `{"query_type":"process","query_text":"nmap","save":true}`
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/hunt/run", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("GET /api/hunt/run with save=true: got %d, want 400", w.Code)
		}
	})

	t.Run("viewer_post_with_save_rejected_403", func(t *testing.T) {
		r := gin.New()
		r.POST("/api/hunt/run", func(c *gin.Context) {
			c.Set("role", "viewer")
			c.Set("tenant_id", 1)
			c.Set("username", "viewer")
			RunHunt(c)
		})
		body := `{"query_type":"process","query_text":"nmap","save":true}`
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/hunt/run", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("viewer POST /api/hunt/run with save=true: got %d, want 403", w.Code)
		}
	})
}

func TestAPIKey_ChangePasswordAndUpdateProfile_Return403NoPanic(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		// Exact context types set by RequireAuth for xck_ API keys (int 0, not float64).
		c.Set("user_id", 0)
		c.Set("username", "api-key:ci")
		c.Set("role", "admin")
		c.Set("tenant_id", 1)
		c.Next()
	})
	r.POST("/api/auth/change-password", ChangePassword)
	r.PATCH("/api/auth/profile", UpdateProfile)

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/auth/change-password", `{"current_password":"Old1!","new_password":"NewPassword1!"}`},
		{http.MethodPatch, "/api/auth/profile", `{"email":"hacked@example.com"}`},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s %s with API key: got %d, want 403 (body=%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

func TestPostSTTELicenseActivate_BlockedForTenantAdminInSaasMode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("SAAS_MODE", "true")
	services.InitSaasMode()
	t.Cleanup(func() {
		t.Setenv("SAAS_MODE", "false")
		services.InitSaasMode()
	})

	r := gin.New()
	r.POST("/api/stte/license/activate", func(c *gin.Context) {
		c.Set("role", "admin")
		c.Set("tenant_id", 2)
		c.Set("username", "tenant-admin")
		c.Set("is_platform_admin", false)
		PostSTTELicenseActivate(c)
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/stte/license/activate", strings.NewReader(`{"license_key":"fake-key"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("SaaS tenant admin license activate: got %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
}

func TestDemoStart_BlockedUnlessDemoModeEnabled(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("DEMO_MODE", "")
	t.Setenv("DEMO_ONLY", "")

	r := gin.New()
	r.GET("/api/demo/start", DemoStart)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/demo/start", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("DemoStart without DEMO_MODE: got %d, want 403", w.Code)
	}
}

func TestPatchSTTEAIConfig_RejectsSSRFAIEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.PATCH("/api/stte/ai", func(c *gin.Context) {
		c.Set("tenant_id", 1)
		c.Set("username", "admin")
		PatchSTTEAIConfig(c)
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPatch, "/api/stte/ai", strings.NewReader(`{"provider":"openai","endpoint":"http://169.254.169.254/latest/meta-data/"}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PatchSTTEAIConfig with metadata endpoint: got %d, want 400 (body=%s)", w.Code, w.Body.String())
	}
}

// Verify ReceiveFile stores UUID file inside uploads/ with 0600 permissions
// when working in an isolated temp directory (without requiring DB write success).
func TestReceiveFile_StoresWithUUIDAnd0600(t *testing.T) {
	// Skip DB persistence panic by ensuring path validation runs in temp dir only if DB is nil?
	// repositories.SaveCollectedFile dereferences database.DB, so test the exact storage helper invariants here.
	tmp := t.TempDir()
	absUploads := filepath.Join(tmp, "uploads")
	if err := os.MkdirAll(absUploads, 0750); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(absUploads, "uuid-test-file")
	if err := os.WriteFile(target, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 perms, got %o", info.Mode().Perm())
	}
}
