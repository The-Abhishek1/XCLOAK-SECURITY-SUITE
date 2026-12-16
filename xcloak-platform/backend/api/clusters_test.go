//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/middleware"
)

func clustersRouter(tenantID int) *gin.Engine {
	r := gin.New()
	r.Use(injectClaims(tenantID, 1, "analyst"))
	r.GET("/api/clusters", ListAlertClusters)
	r.GET("/api/clusters/:id/alerts", GetClusterAlerts)
	r.GET("/api/clusters/:id/detail", GetClusterDetail)
	r.POST("/api/clusters/:id/suppress", SuppressCluster)
	r.POST("/api/clusters/analyze", TriggerClustering)
	r.POST("/api/clusters/:id/merge", middleware.RequireWriteAccess(), PostClusterMerge)
	return r
}

func insertTestCluster(t *testing.T, tenantID int) int {
	t.Helper()
	var id int
	err := database.DB.QueryRow(`
		INSERT INTO alert_clusters
		  (tenant_id, cluster_key, rule_name, mitre_technique, alert_count, status)
		VALUES ($1, 'test_key', 'test_rule', 'T1566', 1, 'open')
		RETURNING id
	`, tenantID).Scan(&id)
	if err != nil {
		t.Fatalf("insertTestCluster: %v", err)
	}
	t.Cleanup(func() {
		database.DB.Exec(`DELETE FROM alert_clusters WHERE id = $1`, id)
	})
	return id
}

// TestListAlertClusters_ReturnsArray verifies the endpoint returns an array
// even when no clusters exist for the tenant.
func TestListAlertClusters_ReturnsArray(t *testing.T) {
	setupIntegration(t)

	r := clustersRouter(999)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/clusters", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("ListAlertClusters: status = %d; body: %s", w.Code, w.Body.String())
	}
	var resp []any
	json.NewDecoder(w.Body).Decode(&resp)
	if resp == nil {
		t.Error("response must be an array, not null")
	}
}

// TestGetClusterAlerts_Valid verifies that cluster alerts can be fetched
// without error (empty array is fine — cluster may have no alerts yet).
func TestGetClusterAlerts_Valid(t *testing.T) {
	setupIntegration(t)

	clusterID := insertTestCluster(t, 1)
	r := clustersRouter(1)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("/api/clusters/%d/alerts", clusterID), nil))

	if w.Code != http.StatusOK {
		t.Fatalf("GetClusterAlerts: status = %d; body: %s", w.Code, w.Body.String())
	}
}

// TestSuppressCluster_CrossTenant verifies that suppressing another tenant's
// cluster does not affect the original record.
func TestSuppressCluster_CrossTenant(t *testing.T) {
	setupIntegration(t)

	clusterID := insertTestCluster(t, 1)

	r2 := clustersRouter(2)
	w := httptest.NewRecorder()
	r2.ServeHTTP(w, httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("/api/clusters/%d/suppress", clusterID), nil))

	// The cluster should still be in 'open' state under tenant 1
	var status string
	database.DB.QueryRow(`SELECT status FROM alert_clusters WHERE id = $1`, clusterID).Scan(&status)
	if status != "open" {
		t.Errorf("cross-tenant suppress changed cluster status to %q", status)
	}
	if w.Code != http.StatusNotFound {
		t.Errorf("cross-tenant suppress: status = %d, want 404", w.Code)
	}
}

// TestTriggerClustering_ReturnsOK verifies the completed run returns counters.
func TestTriggerClustering_ReturnsOK(t *testing.T) {
	setupIntegration(t)

	r := clustersRouter(1)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/clusters/analyze", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("TriggerClustering: status = %d, body: %s", w.Code, w.Body.String())
	}
	var result struct {
		Updated  *int `json:"updated"`
		Promoted *int `json:"promoted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Updated == nil || result.Promoted == nil {
		t.Fatalf("expected completed run counters, got %s", w.Body.String())
	}
}

func TestClusterMergePreservesMembershipOnRerun(t *testing.T) {
	setupIntegration(t)
	var tenantID int
	if err := database.DB.QueryRow(`INSERT INTO tenants (id, name, slug)
		SELECT MAX(id)+1, 'Cluster merge fixture', 'cluster-merge-' || md5(random()::text) FROM tenants
		RETURNING id`).Scan(&tenantID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, query := range []string{
			`DELETE FROM incident_events WHERE tenant_id = $1`,
			`DELETE FROM alert_clusters WHERE tenant_id = $1`,
			`DELETE FROM incidents WHERE tenant_id = $1`,
			`DELETE FROM alerts WHERE tenant_id = $1`,
			`DELETE FROM tenants WHERE id = $1`,
		} {
			if _, err := database.DB.Exec(query, tenantID); err != nil {
				t.Errorf("clean up cluster fixture: %v", err)
			}
		}
	})
	insertAlerts := func(technique string, count int) {
		t.Helper()
		if _, err := database.DB.Exec(`
			INSERT INTO alerts (tenant_id, rule_name, mitre_technique, severity)
			SELECT $1, 'Cluster fixture', $2, 'medium' FROM generate_series(1, $3)
		`, tenantID, technique, count); err != nil {
			t.Fatal(err)
		}
	}
	r := clustersRouter(tenantID)
	call := func(method, path string, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, "/api/clusters"+path, bytes.NewBufferString(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s returned %d: %s", method, path, w.Code, w.Body.String())
		}
		return w
	}
	insertAlerts("T1078", 2)
	insertAlerts("T1059", 2)
	call(http.MethodPost, "/analyze", "")
	var source, target int
	for technique, id := range map[string]*int{"T1078": &source, "T1059": &target} {
		if err := database.DB.QueryRow(`SELECT id FROM alert_clusters WHERE tenant_id=$1 AND mitre_technique=$2`,
			tenantID, technique).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	mergePath := fmt.Sprintf("/%d/merge", source)
	mergeBody := fmt.Sprintf(`{"merge_into_id":%d}`, target)
	call(http.MethodPost, mergePath, mergeBody)
	call(http.MethodPost, mergePath, mergeBody)
	insertAlerts("T1078", 1)
	call(http.MethodPost, "/analyze", "")
	call(http.MethodPost, "/analyze", "")
	readDetail := func(id int) clusterListRow {
		t.Helper()
		var body struct {
			Cluster clusterListRow `json:"cluster"`
		}
		w := call(http.MethodGet, fmt.Sprintf("/%d/detail", id), "")
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Cluster
	}
	if row := readDetail(source); row.Status != "merged" || row.MergedIntoID != target || row.AlertCount != 0 {
		t.Errorf("source should link to target with no members: %+v", row)
	}
	row := readDetail(target)
	if row.AlertCount != 5 || row.Status != "promoted" || row.IncidentID == 0 {
		t.Fatalf("target should own exactly five alerts and a linked incident: %+v", row)
	}
	var events int
	if err := database.DB.QueryRow(`SELECT COUNT(*) FROM incident_events
		WHERE tenant_id=$1 AND incident_id=$2 AND event_type='cluster_promoted'`, tenantID, row.IncidentID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("want one promotion event, got %d (%v)", events, err)
	}
}
