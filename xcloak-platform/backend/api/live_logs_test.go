//go:build integration

package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

func liveLogsRouter() *gin.Engine {
	r := gin.New()
	r.GET("/api/agents/:id/logs/stream", LiveLogsWS)
	return r
}

func TestLiveLogsWSReadOnlyAndResume(t *testing.T) {
	setupIntegration(t)
	agentID := insertTestAgent(t)
	server := httptest.NewServer(liveLogsRouter())
	t.Cleanup(server.Close)

	newTicket := func(tenantID int, role string) string {
		t.Helper()
		ticket := uuid.NewString()
		var userID int
		username := "ws-test-" + ticket
		err := database.DB.QueryRow(`INSERT INTO users (username, email, password_hash, tenant_id, role)
			VALUES ($1, $2, 'test', $3, $4) RETURNING id`, username, username+"@example.test", tenantID, role).Scan(&userID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.DB.Exec("DELETE FROM users WHERE id=$1", userID) })
		if err := services.StoreWSTicket(ticket, services.WSTicketClaims{
			UserID: userID, TenantID: tenantID, LegacyHash: ticket, ExpiresAt: time.Now().Add(time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		return ticket
	}
	connect := func(ticket string, cursor int, wantStatus int) *websocket.Conn {
		t.Helper()
		path := fmt.Sprintf("ws%s/api/agents/%d/logs/stream?ticket=%s&after_id=%d",
			server.URL[len("http"):], agentID, ticket, cursor)
		conn, response, err := websocket.DefaultDialer.Dial(path, nil)
		if wantStatus != http.StatusSwitchingProtocols {
			if conn != nil {
				conn.Close()
				t.Fatal("unexpected upgrade")
			}
			if response == nil || response.StatusCode != wantStatus {
				t.Fatalf("want status %d, got response %v (%v)", wantStatus, response, err)
			}
			response.Body.Close()
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var confirmation struct{ Type string }
		if err := conn.ReadJSON(&confirmation); err != nil || confirmation.Type != "connected" {
			t.Fatalf("connection confirmation = %+v (%v)", confirmation, err)
		}
		return conn
	}
	insert := func(message string) int {
		t.Helper()
		var id int
		if err := database.DB.QueryRow(`
			INSERT INTO endpoint_logs (tenant_id, agent_id, log_source, log_message, parsed_fields)
			VALUES (1, $1, 'auth', $2, '{"severity":"info","extra":{"token":"fixture"},"password":"fixture"}')
			RETURNING id`, agentID, message).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.DB.Exec("DELETE FROM endpoint_logs WHERE id = $1 AND agent_id = $2", id, agentID) })
		return id
	}

	ticket := newTicket(1, "admin")
	conn := connect(ticket, 0, http.StatusSwitchingProtocols)
	var info struct{ Type string }
	if err := conn.ReadJSON(&info); err != nil || info.Type != "info" {
		t.Fatalf("initial frame = %+v (%v)", info, err)
	}
	var tasks int
	if err := database.DB.QueryRow("SELECT COUNT(*) FROM agent_tasks WHERE agent_id = $1", agentID).Scan(&tasks); err != nil || tasks != 0 {
		t.Fatalf("opening the stream queued %d tasks (%v)", tasks, err)
	}
	firstID := insert("first log")
	var first wsLogEntry
	if err := conn.ReadJSON(&first); err != nil || first.ID != firstID || first.Message != "first log" {
		t.Fatalf("first frame = %+v (%v)", first, err)
	}
	conn.Close()
	connect(ticket, firstID, http.StatusUnauthorized)
	connect(newTicket(2, "admin"), firstID, http.StatusNotFound)

	secondID := insert("second log with raw fields")
	resumed := connect(newTicket(1, "viewer"), firstID, http.StatusSwitchingProtocols)
	var second wsLogEntry
	if err := resumed.ReadJSON(&second); err != nil || second.ID != secondID {
		t.Fatalf("resumed frame = %+v (%v)", second, err)
	}
	if second.Message != "Raw message is restricted for viewer accounts." || second.ParsedFields != `{"severity":"info"}` {
		t.Fatalf("viewer received unexpected fields: %+v", second)
	}
}

// TestLiveLogsWS_MissingTicket verifies that a WS connection attempt without a
// ticket is rejected with 401 before the upgrade — the ticket check runs first.
func TestLiveLogsWS_MissingTicket(t *testing.T) {
	setupIntegration(t)

	r := liveLogsRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/agents/1/logs/stream", nil))

	if w.Code != http.StatusUnauthorized {
		t.Errorf("missing ticket: status = %d, want 401", w.Code)
	}
}

// TestLiveLogsWS_InvalidTicket verifies that a garbage ticket is rejected 401.
func TestLiveLogsWS_InvalidTicket(t *testing.T) {
	setupIntegration(t)

	r := liveLogsRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/api/agents/1/logs/stream?ticket=not-a-real-ticket", nil))

	if w.Code != http.StatusUnauthorized {
		t.Errorf("invalid ticket: status = %d, want 401", w.Code)
	}
}

// TestLiveLogsWS_InvalidAgentID verifies that a non-numeric agent ID returns
// 400 before any ticket validation (agent ID check runs first).
func TestLiveLogsWS_InvalidAgentID(t *testing.T) {
	setupIntegration(t)

	r := liveLogsRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/api/agents/not-a-number/logs/stream?ticket=anything", nil))

	if w.Code != http.StatusBadRequest {
		t.Errorf("invalid agent ID: status = %d, want 400", w.Code)
	}
}

// TestLiveLogsWS_LogTimestampUsesCollectedAt verifies that endpoint_logs rows
// have a collected_at value that differs from NOW() — i.e., the column actually
// stores the collection time, not the query time. Before the fix, both historical
// and live logs used time.Now() making all log entries appear to arrive at the
// same instant they were viewed, not when the agent collected them.
func TestLiveLogsWS_LogTimestampUsesCollectedAt(t *testing.T) {
	setupIntegration(t)
	agentID := insertTestAgent(t)

	// Insert a log with collected_at set 5 minutes in the past.
	pastTime := time.Now().UTC().Add(-5 * time.Minute)
	unique := fmt.Sprintf("ts-test-%d", time.Now().UnixNano())
	var logID int
	err := database.DB.QueryRow(`
		INSERT INTO endpoint_logs (agent_id, log_source, log_message, collected_at)
		VALUES ($1, 'auth', $2, $3)
		RETURNING id
	`, agentID, unique, pastTime).Scan(&logID)
	if err != nil {
		t.Fatalf("insert test log: %v", err)
	}
	t.Cleanup(func() { database.DB.Exec(`DELETE FROM endpoint_logs WHERE id = $1`, logID) })

	// Read it back with the same query the WS handler uses.
	var ts time.Time
	err = database.DB.QueryRow(`
		SELECT COALESCE(collected_at AT TIME ZONE 'UTC', NOW())
		FROM endpoint_logs WHERE id = $1
	`, logID).Scan(&ts)
	if err != nil {
		t.Fatalf("read collected_at: %v", err)
	}

	// The stored time should be within 1 second of pastTime (not NOW()).
	diff := ts.Sub(pastTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > time.Second {
		t.Errorf("collected_at = %v, want ~%v (diff %v); was time.Now() used instead of collected_at?",
			ts, pastTime, diff)
	}
}
