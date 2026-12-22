package services

import (
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"xcloak-platform/auth"
)

func TestCheckURL_BlocksPrivateMetadataAndTunnelIPs(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1/admin",
		"http://[::1]/admin",
		"http://localhost:8080/",
		"http://10.0.0.1/",
		"http://172.16.0.1/",
		"http://192.168.1.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://[64:ff9b::169.254.169.254]/",            // NAT64 well-known
		"http://[64:ff9b::7f00:1]/",                      // NAT64 loopback
		"http://[64:ff9b:1::10.0.0.1]/",                  // NAT64 local-use
		"http://[2002:7f00:0001::1]/",                    // 6to4 loopback
		"http://[2002:a9fe:a9fe::1]/",                    // 6to4 metadata
		"http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/", // Teredo
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"ftp://example.com/file",
	}

	for _, raw := range blocked {
		if err := CheckURL(raw); err == nil {
			t.Errorf("CheckURL(%q) = nil, expected SSRF block error", raw)
		}
	}
}

func TestNewSafeHTTPClient_BlocksDirectLoopbackDialAndRedirects(t *testing.T) {
	// 1. Direct dial to loopback httptest.Server must be blocked by Transport.DialContext.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewSafeHTTPClient(5 * time.Second)
	resp, err := client.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected NewSafeHTTPClient to block loopback server %s, got HTTP %d", srv.URL, resp.StatusCode)
	}
	if !strings.Contains(err.Error(), "ssrf:") {
		t.Fatalf("expected ssrf error, got: %v", err)
	}

	// 2. CheckRedirect must block redirects to metadata, loopback, and NAT64 targets.
	redirectTargets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/internal",
		"http://[64:ff9b::169.254.169.254]/",
		"http://[2002:a9fe:a9fe::1]/",
		"file:///etc/passwd",
	}
	for _, target := range redirectTargets {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatalf("NewRequest(%q): %v", target, err)
		}
		if err := client.CheckRedirect(req, []*http.Request{req}); err == nil {
			t.Errorf("CheckRedirect(%q) = nil, expected SSRF block", target)
		}
	}
}

func TestValidateForensicArtifactTypes(t *testing.T) {
	defaults, err := ValidateForensicArtifactTypes(nil)
	if err != nil || len(defaults) == 0 {
		t.Fatalf("empty input should return defaults, got (%v, %v)", defaults, err)
	}

	valid, err := ValidateForensicArtifactTypes([]string{"collect_processes", "collect_connections", "collect_processes"})
	if err != nil || len(valid) != 2 {
		t.Fatalf("valid input failed: (%v, %v)", valid, err)
	}

	for _, bad := range []string{"execute_script", "isolate_host", "kill_process", "quarantine_file", "reboot"} {
		if _, err := ValidateForensicArtifactTypes([]string{bad}); err == nil {
			t.Errorf("expected %q to be rejected by DFIR allowlist", bad)
		}
	}
}

func TestRenderRPEReportCSV_EscapesFormulas(t *testing.T) {
	snap := RPEReportSnapshot{
		Title: "Audit Report",
		Metrics: []rpeMetric{
			{Key: "=HYPERLINK(\"http://evil\")", Value: "+cmd|' /C calc'!A0"},
			{Key: "normal_metric", Value: "42"},
		},
	}
	raw, format, err := renderRPEReport(snap, "csv")
	if err != nil || format != "csv" {
		t.Fatalf("renderRPEReport csv failed: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("expected 3 CSV rows, got %d", len(rows))
	}
	if !strings.HasPrefix(rows[1][0], "'=") || !strings.HasPrefix(rows[1][1], "'+") {
		t.Fatalf("expected formula cells to be prefixed with single quote, got %q", rows[1])
	}
	if rows[2][0] != "normal_metric" || rows[2][1] != "42" {
		t.Fatalf("unexpected normal row: %q", rows[2])
	}
}

func TestParseOIDCState_RejectsConfusionMissingExpAndNonce(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-jwt-secret-at-least-32-characters-long")

	// Valid state token
	validTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, OIDCStateClaims{
		Type:     "oidc_state",
		TenantID: 1,
		Nonce:    "nonce-123",
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "state-id-1",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	}).SignedString(auth.JwtSecret())
	if err != nil {
		t.Fatal(err)
	}
	if claims, err := ParseOIDCState(validTok); err != nil || claims.TenantID != 1 || claims.Nonce != "nonce-123" {
		t.Fatalf("expected valid OIDC state to parse, got (%+v, %v)", claims, err)
	}

	// Token confusion: normal session JWT must be rejected
	userJWT, err := auth.GenerateJWT(1, "alice", "admin", 1, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseOIDCState(userJWT); err == nil {
		t.Fatal("expected normal user JWT to be rejected as OIDC state")
	}

	// Missing nonce must be rejected
	noNonce, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, OIDCStateClaims{
		Type:     "oidc_state",
		TenantID: 1,
		Nonce:    "",
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "state-id-2",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	}).SignedString(auth.JwtSecret())
	if _, err := ParseOIDCState(noNonce); err == nil {
		t.Fatal("expected state with empty nonce to be rejected")
	}

	// Missing exp must be rejected
	noExp, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, OIDCStateClaims{
		Type:     "oidc_state",
		TenantID: 1,
		Nonce:    "nonce-123",
		RegisteredClaims: jwt.RegisteredClaims{
			ID: "state-id-3",
		},
	}).SignedString(auth.JwtSecret())
	if _, err := ParseOIDCState(noExp); err == nil {
		t.Fatal("expected state without exp claim to be rejected")
	}
}

func TestLookupGeoIP_AndValidateCVEID(t *testing.T) {
	if _, err := LookupGeoIP("8.8.8.8?fields=evil"); err == nil {
		t.Fatal("LookupGeoIP must reject malformed IP with query injection")
	}
	if _, err := LookupGeoIP("../etc/passwd"); err == nil {
		t.Fatal("LookupGeoIP must reject path traversal string")
	}
	if res, err := LookupGeoIP("10.0.0.5"); err != nil || res.Country != "Private" {
		t.Fatalf("LookupGeoIP private IP failed: (%+v, %v)", res, err)
	}

	if norm, err := ValidateCVEID("cve-2024-12345"); err != nil || norm != "CVE-2024-12345" {
		t.Fatalf("ValidateCVEID valid input failed: (%q, %v)", norm, err)
	}
	for _, bad := range []string{"CVE-2024-123", "CVE-2024-1234&resultsPerPage=9999", "not-a-cve", "../../etc/passwd"} {
		if _, err := ValidateCVEID(bad); err == nil {
			t.Errorf("ValidateCVEID(%q) should fail", bad)
		}
	}
}

func TestRedactHuntRowForViewer(t *testing.T) {
	row := map[string]interface{}{
		"hostname":      "srv-01",
		"log_message":   "secret password=hunter2",
		"parsed_fields": `{"hostname":"srv-01","secret_token":"abc123","src_ip":"10.0.0.1"}`,
	}
	redactHuntRowForViewer(row)
	if row["log_message"] != RestrictedLogMessage {
		t.Fatalf("expected log_message to be redacted, got %v", row["log_message"])
	}
	pf, _ := row["parsed_fields"].(string)
	if strings.Contains(pf, "secret_token") || strings.Contains(pf, "abc123") {
		t.Fatalf("sensitive parsed_fields leaked to viewer: %s", pf)
	}
	if !strings.Contains(pf, "srv-01") {
		t.Fatalf("expected allowed field hostname to remain: %s", pf)
	}
}
