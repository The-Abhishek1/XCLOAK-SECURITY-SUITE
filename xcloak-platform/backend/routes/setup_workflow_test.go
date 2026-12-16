//go:build integration

package routes

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/services"
	"xcloak-platform/testenv"
)

func TestFirstAdministratorSetup(t *testing.T) {
	owner := testenv.SetupDB(t)
	t.Cleanup(func() { owner.Close() })
	databaseName := fmt.Sprintf("setup_fixture_%d", time.Now().UnixNano())
	identifier := pq.QuoteIdentifier(databaseName)
	if _, err := owner.Exec("CREATE DATABASE " + identifier); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := owner.Exec("DROP DATABASE " + identifier); err != nil {
			t.Error(err)
		}
	})
	dsn := testenv.DSN()
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		parsed, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		parsed.Path = "/" + databaseName
		dsn = parsed.String()
	} else {
		dsn += " dbname=" + databaseName
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	previousDB := database.DB
	database.DB = db
	t.Cleanup(func() {
		database.DB = previousDB
		db.Close()
	})
	if err := database.MigrateDB(db); err != nil {
		t.Fatal(err)
	}

	const code = "012345670123456701234567012345670123456701234567"
	digest := sha256.Sum256([]byte(code))
	t.Setenv("DEMO_ONLY", "false")
	t.Setenv("XCLOAK_REQUIRE_SETUP_CODE", "true")
	t.Setenv("XCLOAK_SETUP_CODE_SHA256", hex.EncodeToString(digest[:]))
	t.Setenv("XCLOAK_SELF_HOSTED", "false")
	t.Setenv("XCLOAK_SECURE_AUTH_COOKIES", "false")
	t.Setenv("TLS_CERT_FILE", "")
	t.Setenv("JWT_SECRET", "isolated-first-administrator-test-secret")
	if os.Getenv("REDIS_ADDR") == "" {
		t.Setenv("REDIS_ADDR", "127.0.0.1:6380")
	}
	oldRedis := services.RDB
	services.InitRedis()
	t.Cleanup(func() {
		services.RDB.Close()
		services.RDB = oldRedis
	})
	gin.SetMode(gin.TestMode)
	router := gin.New()
	SetupRoutes(router)

	send := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	require := func(res *httptest.ResponseRecorder, status int) {
		t.Helper()
		if res.Code != status {
			t.Fatalf("HTTP %d, want %d: %s", res.Code, status, res.Body.String())
		}
	}
	checkSetup := func(wantRequired bool) {
		t.Helper()
		res := send(http.MethodGet, "/api/auth/setup", "")
		require(res, http.StatusOK)
		var state struct{ Enabled, Required bool }
		if err := json.Unmarshal(res.Body.Bytes(), &state); err != nil || !state.Enabled || state.Required != wantRequired {
			t.Fatalf("setup status=%+v, want required=%t, err=%v", state, wantRequired, err)
		}
	}
	signup := func(name string) string {
		return fmt.Sprintf(`{"code":"%s","organization":"Fixture Company","username":"%s","email":"%s@example.test","password":"Fixture-Passphrase-73!"}`, code, name, name)
	}

	checkSetup(true)
	require(send(http.MethodPost, "/api/auth/register", "{}"), http.StatusNotFound)
	require(send(http.MethodPost, "/api/signup", "{}"), http.StatusNotFound)
	wrongCode := strings.Replace(signup("operator"), code, strings.Repeat("f", 48), 1)
	require(send(http.MethodPost, "/api/auth/setup", wrongCode), http.StatusForbidden)

	responses := make(chan *httptest.ResponseRecorder, 2)
	for _, name := range []string{"operatorone", "operatortwo"} {
		go func() {
			responses <- send(http.MethodPost, "/api/auth/setup", signup(name))
		}()
	}
	counts := map[int]int{}
	for range 2 {
		res := <-responses
		counts[res.Code]++
		if res.Code != http.StatusCreated && res.Code != http.StatusConflict {
			t.Fatalf("unexpected setup response %d: %s", res.Code, res.Body.String())
		}
	}
	if counts[http.StatusCreated] != 1 || counts[http.StatusConflict] != 1 {
		t.Fatalf("want one setup and one conflict, got %v", counts)
	}
	checkSetup(false)

	var username, role, company string
	if err := db.QueryRow(`
		SELECT u.username, u.role, t.name FROM users u JOIN tenants t ON t.id = u.tenant_id
		WHERE t.id = 1 AND t.initial_setup_completed_at IS NOT NULL`).Scan(&username, &role, &company); err != nil {
		t.Fatal(err)
	}
	if role != "admin" || company != "Fixture Company" {
		t.Fatalf("created account role=%q company=%q", role, company)
	}
	login := send(http.MethodPost, "/api/auth/login", fmt.Sprintf(`{"username":"%s","password":"Fixture-Passphrase-73!"}`, username))
	require(login, http.StatusOK)
	var foundToken bool
	for _, cookie := range login.Result().Cookies() {
		if cookie.Name == "token" {
			foundToken = cookie.HttpOnly && !cookie.Secure && cookie.Value != ""
		}
	}
	if !foundToken {
		t.Fatal("loopback setup login did not issue the expected HTTP-only session cookie")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var recorded bool
		if err := db.QueryRow(`
			SELECT EXISTS (SELECT 1 FROM sessions WHERE username = $1)
			   AND EXISTS (SELECT 1 FROM audit_logs WHERE username = $1 AND action = 'login_success')`,
			username).Scan(&recorded); err != nil {
			t.Fatal(err)
		}
		if recorded {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("administrator sign-in did not create session and audit records")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Account removal in this disposable fixture does not reopen setup.
	if _, err := db.Exec(`DELETE FROM users WHERE tenant_id = 1`); err != nil {
		t.Fatal(err)
	}
	checkSetup(false)
	require(send(http.MethodPost, "/api/auth/setup", signup("operatoragain")), http.StatusConflict)

	t.Setenv("XCLOAK_REQUIRE_SETUP_CODE", "false")
	router = gin.New()
	SetupRoutes(router)
	require(send(http.MethodPost, "/api/auth/register",
		`{"username":"legacyfixture","email":"legacyfixture@example.test","password":"Fixture-Passphrase-73!"}`), http.StatusOK)
	if err := db.QueryRow(`SELECT role FROM users WHERE username = 'legacyfixture'`).Scan(&role); err != nil || role != "analyst" {
		t.Fatalf("legacy registration after setup returned role=%q err=%v", role, err)
	}
}
