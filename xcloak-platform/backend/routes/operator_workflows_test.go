//go:build integration

package routes

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"

	"xcloak-platform/api"
	"xcloak-platform/auth"
	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
	"xcloak-platform/testenv"
)

func fixtureTOTPCodes(t *testing.T, secret string) func(int64) string {
	t.Helper()
	key, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return func(step int64) string {
		var counter [8]byte
		binary.BigEndian.PutUint64(counter[:], uint64(step))
		mac := hmac.New(sha1.New, key)
		mac.Write(counter[:])
		sum := mac.Sum(nil)
		offset := sum[len(sum)-1] & 0xf
		return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:offset+4])&0x7fffffff)%1000000)
	}
}

type smtpReportMessage struct {
	recipients []string
	data       []byte
}

func startReportSMTPFixture(t *testing.T) (string, <-chan smtpReportMessage, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	messages := make(chan smtpReportMessage, 8)
	var mode atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				client := textproto.NewConn(conn)
				if client.PrintfLine("220 loopback SMTP fixture") != nil {
					return
				}
				var message smtpReportMessage
				for {
					line, err := client.ReadLine()
					if err != nil {
						return
					}
					if strings.HasPrefix(line, "RCPT TO:") {
						message.recipients = append(message.recipients, strings.TrimPrefix(line, "RCPT TO:"))
					}
					if line == "DATA" {
						if client.PrintfLine("354 send message") != nil {
							return
						}
						message.data, err = client.ReadDotBytes()
						if err != nil {
							return
						}
						messages <- message
						switch mode.Load() {
						case 1:
							_ = client.PrintfLine("554 rejected by fixture")
							return
						case 2:
							return // relay closes the connection without reporting acceptance
						}
					}
					if client.PrintfLine("250 accepted") != nil {
						return
					}
				}
			}()
		}
	}()
	return listener.Addr().String(), messages, &mode
}

func TestOperatorWorkflows(t *testing.T) {
	t.Setenv("JWT_SECRET", "isolated-operator-workflow-test-secret")
	if os.Getenv("REDIS_ADDR") == "" {
		client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:0", MaxRetries: -1, DialerRetries: 1})
		services.RDB = client
		t.Cleanup(func() { client.Close() })
	} else {
		services.InitRedis()
	}
	gin.SetMode(gin.TestMode)
	owner := testenv.SetupDB(t)
	t.Cleanup(func() { owner.Close() })
	testenv.LoadFixtures(t, owner)
	_, err := owner.Exec(`
		INSERT INTO alerts (id, tenant_id, agent_id, rule_name, log_message)
		VALUES (4, 2, 3, 'Private archive fixture', 'separate tenant');
		SELECT setval(pg_get_serial_sequence('alerts', 'id'), 4);
		INSERT INTO cases (id, tenant_id, title) VALUES (1, 1, 'First case'), (2, 2, 'Other case'), (3, 1, 'Second case');
		SELECT setval(pg_get_serial_sequence('cases', 'id'), 3);
	`)
	if err != nil {
		t.Fatal(err)
	}

	dsn := testenv.DSN()
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		dsn, err = pq.ParseURL(dsn)
		if err != nil {
			t.Fatal(err)
		}
	}
	app, err := sql.Open("postgres", dsn+" role=xcloak_app")
	if err != nil {
		t.Fatal(err)
	}
	app.SetMaxOpenConns(1)
	if err := app.Ping(); err != nil {
		app.Close()
		t.Fatal(err)
	}
	database.DB = app
	t.Cleanup(func() { database.DB = nil; app.Close() })

	mux := gin.New()
	SetupRoutes(mux)
	token := func(tenant int, role, user string, platform bool) string {
		t.Helper()
		var id int
		err := owner.QueryRow(`INSERT INTO users (username, email, password_hash, tenant_id, role, is_platform_admin)
			VALUES ($1::text, $1::text || '@example.test', 'fixture', $2, $3, $4) RETURNING id`,
			user, tenant, role, platform).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		value, err := auth.GenerateJWT(id, user, role, tenant, platform, 0)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	admin := token(1, "admin", "fixture-admin", false)
	analyst := token(1, "analyst", "fixture-analyst", false)
	viewer := token(1, "viewer", "fixture-viewer", false)
	otherAdmin := token(2, "admin", "other-admin", false)

	requestFrom := func(t *testing.T, peer, method, path, credential, payload string, expected int, out any) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(payload))
		if peer != "" {
			req.RemoteAddr = peer
		}
		req.Header.Set("Content-Type", "application/json")
		if credential != "" {
			req.Header.Set("Authorization", "Bearer "+credential)
		}
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, req)
		if response.Code != expected {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, response.Code, expected, response.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(response.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
		return response
	}

	request := func(t *testing.T, method, path, credential, payload string, expected int, out any) *httptest.ResponseRecorder {
		t.Helper()
		return requestFrom(t, "", method, path, credential, payload, expected, out)
	}

	// /api/mdm/self-enroll uses RateLimitAuth (10 req/min per client IP). The
	// suite enrolls more devices than that from one process, so each enrollment
	// uses its own TEST-NET peer. Production rate limiting stays unchanged.
	enrollPeerSeq := 0
	enrollRequest := func(t *testing.T, payload string, expected int, out any) *httptest.ResponseRecorder {
		t.Helper()
		enrollPeerSeq++
		peer := fmt.Sprintf("198.51.100.%d:%d", (enrollPeerSeq%250)+1, 20000+enrollPeerSeq)
		return requestFrom(t, peer, http.MethodPost, "/api/mdm/self-enroll", "", payload, expected, out)
	}

	t.Run("framework compliance records scoped control assessments", func(t *testing.T) {
		const frameworks = "/api/fce/frameworks"
		const controls = "/api/fce/controls"
		const assessments = "/api/fce/assessments"
		type created struct {
			ID        int
			Framework string `json:"framework_id"`
		}
		frameworkBody := `{"name":"Pilot controls","category":"custom"}`
		request(t, http.MethodPost, frameworks, viewer, frameworkBody, 403, nil)
		var framework created
		request(t, http.MethodPost, frameworks, admin, frameworkBody, 200, &framework)
		if framework.ID == 0 || framework.Framework == "" {
			t.Fatal("framework creation returned no identity")
		}
		t.Cleanup(func() {
			for _, table := range []string{"fce_notifications", "fce_assessments", "fce_controls", "fce_frameworks"} {
				if _, err := owner.Exec("DELETE FROM "+table+" WHERE tenant_id='1' AND framework_id=$1", framework.Framework); err != nil {
					t.Error(err)
				}
			}
			if _, err := owner.Exec(`DELETE FROM fce_audit WHERE tenant_id='1' AND
			    (object_id=$1 OR object_name IN ('Pilot controls','MFA verified','Logs reviewed','Restore exercise','Excluded control'))`, framework.Framework); err != nil {
				t.Error(err)
			}
		})
		frameworkPath := fmt.Sprintf("%s/%d", frameworks, framework.ID)
		assessmentBody := fmt.Sprintf(`{"framework_id":%q,"framework_name":"Client supplied name","notes":"Evidence reviewed in the pilot"}`, framework.Framework)
		request(t, http.MethodPost, assessments, admin, assessmentBody, 409, nil)
		request(t, http.MethodPost, assessments, otherAdmin, assessmentBody, 404, nil)
		request(t, http.MethodPost, assessments, viewer, assessmentBody, 403, nil)
		request(t, http.MethodPatch, frameworkPath, admin, `{"overall_score":100}`, 400, nil)
		request(t, http.MethodPatch, frameworkPath, otherAdmin, `{"is_active":false}`, 404, nil)

		for i, fixture := range []struct{ name, status string }{
			{"MFA verified", "passed"}, {"Logs reviewed", "failed"}, {"Restore exercise", ""}, {"Excluded control", "not_applicable"},
		} {
			payload := fmt.Sprintf(`{"framework_id":%q,"control_id":"FCE-%d","name":%q,"risk_level":"critical"}`, framework.Framework, i, fixture.name)
			if i == 0 {
				request(t, http.MethodPost, controls, viewer, payload, 403, nil)
				request(t, http.MethodPost, controls, otherAdmin, payload, 404, nil)
			}
			var control created
			request(t, http.MethodPost, controls, admin, payload, 201, &control)
			request(t, http.MethodPost, controls, admin, payload, 409, nil)
			path := fmt.Sprintf("%s/%d", controls, control.ID)
			if i == 0 {
				request(t, http.MethodPatch, path, otherAdmin, `{"assessment_status":"failed"}`, 404, nil)
				request(t, http.MethodPatch, path, viewer, `{"notes":"unauthorized"}`, 403, nil)
				request(t, http.MethodPatch, path, admin, `{"assessment_status":"invalid"}`, 400, nil)
				request(t, http.MethodPost, assessments, admin, assessmentBody, 409, nil)
			}
			if fixture.status != "" {
				request(t, http.MethodPatch, path, admin, fmt.Sprintf(`{"assessment_status":%q}`, fixture.status), 200, nil)
			}
		}
		var receipt struct {
			ID    int
			Score int
		}
		request(t, http.MethodPost, assessments, admin, assessmentBody, 200, &receipt)
		if receipt.ID == 0 || receipt.Score != 33 {
			t.Fatalf("invalid assessment receipt: %+v", receipt)
		}
		var history []struct {
			ID         int
			Name       string `json:"framework_name"`
			Total      int    `json:"total_controls"`
			Passed     int
			Failed     int
			Excluded   int `json:"not_applicable"`
			Unreviewed int `json:"not_assessed"`
		}
		request(t, http.MethodGet, assessments, viewer, "", 200, &history)
		if len(history) != 1 || history[0].ID != receipt.ID || history[0].Name != "Pilot controls" || history[0].Total != 4 ||
			history[0].Passed != 1 || history[0].Failed != 1 || history[0].Excluded != 1 || history[0].Unreviewed != 1 {
			t.Fatalf("unexpected assessment history: %+v", history)
		}
		request(t, http.MethodGet, assessments, otherAdmin, "", 200, &history)
		if len(history) != 0 {
			t.Fatal("another tenant could read the assessment")
		}
		var dashboard struct {
			Score     int  `json:"overall_score"`
			Assessed  int  `json:"assessed_frameworks"`
			Critical  int  `json:"critical_findings"`
			CanManage bool `json:"can_manage"`
		}
		request(t, http.MethodGet, "/api/fce/dashboard", viewer, "", 200, &dashboard)
		if dashboard.Score != 33 || dashboard.Assessed != 1 || dashboard.Critical != 1 || dashboard.CanManage {
			t.Fatalf("invalid dashboard: %+v", dashboard)
		}

		if _, err := owner.Exec(`REVOKE INSERT ON fce_audit FROM xcloak_app`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := owner.Exec(`GRANT INSERT ON fce_audit TO xcloak_app`); err != nil {
				t.Error(err)
			}
		}()
		request(t, http.MethodPost, assessments, admin, assessmentBody, 500, nil)
		request(t, http.MethodGet, assessments, viewer, "", 200, &history)
		if len(history) != 1 || history[0].ID != receipt.ID {
			t.Fatalf("failed assessment left history: %+v", history)
		}
		if _, err := owner.Exec(`GRANT INSERT ON fce_audit TO xcloak_app`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodDelete, frameworkPath, admin, "", 409, nil)
		request(t, http.MethodPatch, frameworkPath, admin, `{"is_active":false}`, 200, nil)
		request(t, http.MethodPost, assessments, admin, assessmentBody, 409, nil)
		request(t, http.MethodGet, "/api/fce/dashboard", viewer, "", 200, &dashboard)
		if dashboard.Assessed != 0 || dashboard.Critical != 0 {
			t.Fatalf("archived framework remains in active metrics: %+v", dashboard)
		}
	})

	t.Run("framework evidence stores files and protects tenant provenance", func(t *testing.T) {
		const evidence = "/api/fce/evidence"
		var framework, foreign struct {
			FrameworkID string `json:"framework_id"`
		}
		request(t, http.MethodPost, "/api/fce/frameworks", admin, `{"name":"Evidence workflow fixture"}`, 200, &framework)
		request(t, http.MethodPost, "/api/fce/frameworks", otherAdmin, `{"name":"Foreign evidence workflow fixture"}`, 200, &foreign)
		t.Cleanup(func() {
			for _, table := range []string{"fce_evidence", "fce_controls", "fce_frameworks"} {
				if _, err := owner.Exec("DELETE FROM "+table+" WHERE framework_id IN ($1,$2)", framework.FrameworkID, foreign.FrameworkID); err != nil {
					t.Error(err)
				}
			}
			if _, err := owner.Exec(`DELETE FROM fce_audit WHERE object_name IN
				('Evidence workflow fixture','Foreign evidence workflow fixture','Evidence review fixture','Evidence source reference','Evidence source missing','Evidence legacy record')`); err != nil {
				t.Error(err)
			}
		})
		var control struct{ ID int }
		request(t, http.MethodPost, "/api/fce/controls", admin,
			fmt.Sprintf(`{"framework_id":%q,"control_id":"E1","name":"Evidence review fixture"}`, framework.FrameworkID), 201, &control)
		if _, err := owner.Exec(`UPDATE fce_controls SET evidence_count=77 WHERE id=$1`, control.ID); err != nil {
			t.Fatal(err)
		}

		metadata := func(frameworkID, controlID, name, source string) string {
			return fmt.Sprintf(`{"framework_id":%q,"control_id":%q,"name":%q,"source":%q}`, frameworkID, controlID, name, source)
		}
		upload := func(who, data string, content []byte, expected int) *httptest.ResponseRecorder {
			t.Helper()
			var body bytes.Buffer
			parts := multipart.NewWriter(&body)
			if err := parts.WriteField("metadata", data); err != nil {
				t.Fatal(err)
			}
			file, err := parts.CreateFormFile("file", "contract-fixture.pdf")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write(content); err != nil {
				t.Fatal(err)
			}
			if err := parts.Close(); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, evidence, &body)
			req.Header.Set("Content-Type", parts.FormDataContentType())
			req.Header.Set("Authorization", "Bearer "+who)
			res := httptest.NewRecorder()
			mux.ServeHTTP(res, req)
			if res.Code != expected {
				t.Fatalf("evidence upload returned %d, want %d: %s", res.Code, expected, res.Body.String())
			}
			return res
		}
		file := []byte("%PDF fixture evidence with exact bytes\n")
		body := metadata(framework.FrameworkID, "E1", "Evidence workflow fixture", "")
		upload(viewer, body, file, 403)
		upload(otherAdmin, body, file, 404)
		upload(admin, metadata(foreign.FrameworkID, "", "Evidence workflow fixture", ""), file, 404)
		upload(admin, metadata(framework.FrameworkID, "UNKNOWN", "Evidence workflow fixture", ""), file, 404)
		upload(admin, body, nil, 400)
		upload(admin, body, make([]byte, (8<<20)+1), 413)
		var stored struct{ ID int }
		if err := json.Unmarshal(upload(admin, body, file, 201).Body.Bytes(), &stored); err != nil || stored.ID <= 0 {
			t.Fatalf("upload did not return a record: %+v %v", stored, err)
		}

		checkLinks := func(want int) {
			t.Helper()
			var controls []struct {
				Evidence int `json:"evidence_count"`
			}
			request(t, http.MethodGet, "/api/fce/controls?framework_id="+framework.FrameworkID, viewer, "", 200, &controls)
			var gap struct {
				Missing int `json:"missing_evidence"`
				Gaps    []struct {
					Evidence int `json:"evidence_count"`
				}
			}
			request(t, http.MethodGet, "/api/fce/gaps?framework_id="+framework.FrameworkID, viewer, "", 200, &gap)
			if len(controls) != 1 || controls[0].Evidence != want || len(gap.Gaps) != 1 || gap.Gaps[0].Evidence != want ||
				(want == 0) != (gap.Missing == 1) {
				t.Fatalf("unexpected evidence rollup: controls=%+v gaps=%+v", controls, gap)
			}
		}
		checkLinks(1)

		filePath := fmt.Sprintf("%s/%d/download", evidence, stored.ID)
		response := request(t, http.MethodGet, filePath, viewer, "", 200, nil)
		disposition, params, err := mime.ParseMediaType(response.Header().Get("Content-Disposition"))
		if err != nil || disposition != "attachment" || params["filename"] != "contract-fixture.pdf" ||
			response.Header().Get("Cache-Control") != "private, no-store" || response.Header().Get("Content-Type") != "application/octet-stream" ||
			response.Header().Get("X-Content-Type-Options") != "nosniff" || !bytes.Equal(response.Body.Bytes(), file) {
			t.Fatalf("evidence download changed content or safety headers: %v %v", response.Header(), err)
		}
		request(t, http.MethodGet, filePath, otherAdmin, "", 404, nil)
		var unscoped int
		if err := app.QueryRow(`SELECT count(*) FROM fce_evidence`).Scan(&unscoped); err != nil || unscoped != 0 {
			t.Fatalf("unscoped application access: %d %v", unscoped, err)
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(file))
		if _, err := owner.Exec(`UPDATE fce_evidence SET file_hash='incorrect-digest' WHERE id=$1`, stored.ID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, filePath, viewer, "", 500, nil)
		if _, err := owner.Exec(`UPDATE fce_evidence SET file_hash=$2 WHERE id=$1`, stored.ID, digest); err != nil {
			t.Fatal(err)
		}

		verification := fmt.Sprintf("%s/%d/verification", evidence, stored.ID)
		request(t, http.MethodPatch, verification, viewer, `{"verified":true}`, 403, nil)
		request(t, http.MethodPatch, verification, otherAdmin, `{"verified":true}`, 404, nil)
		request(t, http.MethodPatch, verification, admin, `{}`, 400, nil)
		request(t, http.MethodPatch, verification, admin, `{"verified":true}`, 200, nil)
		request(t, http.MethodPatch, verification, admin, `{"verified":true}`, 200, nil)
		var rows []struct {
			ID       int
			HasFile  bool   `json:"has_file"`
			Hash     string `json:"file_hash"`
			Size     int    `json:"file_size_bytes"`
			Verified bool
			Reviewer string `json:"verified_by"`
		}
		listURL := evidence + "?framework_id=" + framework.FrameworkID
		response = request(t, http.MethodGet, listURL, viewer, "", 200, &rows)
		if len(rows) != 1 || !rows[0].HasFile || rows[0].Hash != digest || rows[0].Size != len(file) ||
			!rows[0].Verified || rows[0].Reviewer != "fixture-admin" || bytes.Contains(response.Body.Bytes(), file) {
			t.Fatalf("invalid evidence metadata: %+v", rows)
		}
		request(t, http.MethodGet, listURL, otherAdmin, "", 200, &rows)
		if len(rows) != 0 {
			t.Fatal("another tenant could list private evidence")
		}
		var audits int
		if err := owner.QueryRow(`SELECT count(*) FROM fce_audit WHERE tenant_id='1' AND object_name='Evidence workflow fixture' AND action='evidence_verified'`).Scan(&audits); err != nil || audits != 1 {
			t.Fatalf("retry duplicated review audit: %d %v", audits, err)
		}
		request(t, http.MethodPatch, verification, admin, `{"verified":false}`, 200, nil)
		var verified bool
		if err := owner.QueryRow(`SELECT verified FROM fce_evidence WHERE id=$1`, stored.ID).Scan(&verified); err != nil || verified {
			t.Fatalf("verification did not clear: %t %v", verified, err)
		}

		if _, err := owner.Exec(`REVOKE INSERT ON fce_audit FROM xcloak_app`); err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if _, err := owner.Exec(`GRANT INSERT ON fce_audit TO xcloak_app`); err != nil {
					t.Error(err)
				}
			}()
			request(t, http.MethodDelete, fmt.Sprintf("%s/%d", evidence, stored.ID), admin, "", 500, nil)
			request(t, http.MethodGet, filePath, viewer, "", 200, nil)
			upload(admin, body, file, 500)
			request(t, http.MethodGet, listURL, viewer, "", 200, &rows)
			if len(rows) != 1 || rows[0].ID != stored.ID {
				t.Fatalf("failed audit write left changed evidence: %+v", rows)
			}
		}()

		request(t, http.MethodDelete, fmt.Sprintf("%s/%d", evidence, stored.ID), otherAdmin, "", 404, nil)
		request(t, http.MethodDelete, fmt.Sprintf("%s/%d", evidence, stored.ID), admin, "", 200, nil)
		request(t, http.MethodGet, filePath, viewer, "", 404, nil)
		checkLinks(0)

		var reference struct{ ID int }
		request(t, http.MethodPost, evidence, admin, metadata(framework.FrameworkID, "E1", "Evidence source reference", "Ticket E-101"), 200, &reference)
		request(t, http.MethodGet, fmt.Sprintf("%s/%d/download", evidence, reference.ID), viewer, "", 404, nil)
		checkLinks(1)
		if _, err := owner.Exec(`UPDATE fce_evidence SET expires_at=(NOW() AT TIME ZONE 'UTC')-INTERVAL '1 day' WHERE id=$1`, reference.ID); err != nil {
			t.Fatal(err)
		}
		checkLinks(0)
		request(t, http.MethodPost, evidence, admin, metadata(framework.FrameworkID, "", "Evidence source missing", ""), 200, &reference)
		request(t, http.MethodPatch, fmt.Sprintf("%s/%d/verification", evidence, reference.ID), admin, `{"verified":true}`, 409, nil)
		if _, err := owner.Exec(`INSERT INTO fce_evidence (tenant_id,evidence_id,framework_id,name,uploaded_by)
			SELECT '1','PAGINATION-FCE-' || n,$1,'Evidence legacy record','fixture' FROM generate_series(1,101) n`, framework.FrameworkID); err != nil {
			t.Fatal(err)
		}
		response = request(t, http.MethodGet, listURL, viewer, "", 200, &rows)
		if len(rows) != 100 || response.Header().Get("X-Next-Evidence-ID") == "" {
			t.Fatalf("missing first evidence page: %d", len(rows))
		}
		cursor := response.Header().Get("X-Next-Evidence-ID")
		last := rows[len(rows)-1].ID
		response = request(t, http.MethodGet, listURL+"&before_id="+cursor, viewer, "", 200, &rows)
		if len(rows) != 3 || rows[0].ID >= last || response.Header().Get("X-Next-Evidence-ID") != "" {
			t.Fatalf("missing or repeated older evidence: %+v", rows)
		}
	})

	t.Run("framework controls search across pages and preserve review provenance", func(t *testing.T) {
		const path = "/api/fce/controls"
		const framework = "CONTROL-PAGING"
		if _, err := owner.Exec(`INSERT INTO fce_controls (tenant_id,framework_id,control_id,name)
			SELECT '1',$1,'P-'||lpad(i::text,4,'0'),'Inventory control' FROM generate_series(1,501) AS i`, framework); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`DELETE FROM fce_controls WHERE framework_id=$1`, framework); err != nil {
				t.Error(err)
			}
			if _, err := owner.Exec(`DELETE FROM fce_audit WHERE object_type='control' AND details LIKE $1`, "Framework: "+framework+"%"); err != nil {
				t.Error(err)
			}
		})
		create := func(tenant, code, name string) int {
			t.Helper()
			var id int
			if err := owner.QueryRow(`INSERT INTO fce_controls (tenant_id,framework_id,control_id,name,description,requirement,risk_level,assessment_status)
				VALUES ($1,$2,$3,$4,'Legacy evidence source','Record 100%_matched controls','high','failed') RETURNING id`,
				tenant, framework, code, name).Scan(&id); err != nil {
				t.Fatal(err)
			}
			return id
		}
		target := create("1", "Z-REVIEW", "Archive retention")
		tied := create("1", "Z-REVIEW", "Legacy duplicate identifier")
		foreign := create("2", "A-PRIVATE", "Other tenant control")
		type control struct {
			ID       int
			Name     string
			Notes    *string
			Status   string     `json:"assessment_status"`
			Reviewed *time.Time `json:"last_reviewed_at"`
			Reviewer *string    `json:"reviewed_by"`
		}
		query := path + "?framework_id=" + framework
		var rows []control
		headers := request(t, http.MethodGet, query, viewer, "", 200, &rows).Header()
		first := rows
		if len(first) != 500 || headers.Get("Cache-Control") != "private, no-store" || headers.Get("X-Next-Control-ID") != strconv.Itoa(first[499].ID) {
			t.Fatalf("unexpected legacy page: %d controls, %v", len(first), headers)
		}
		rows = nil
		headers = request(t, http.MethodGet, query+"&after_id="+headers.Get("X-Next-Control-ID")+"&limit=2", viewer, "", 200, &rows).Header()
		if len(rows) != 2 || rows[0].ID == first[499].ID || rows[1].ID != target || headers.Get("X-Next-Control-ID") != strconv.Itoa(target) {
			t.Fatalf("unexpected next page: %v, %v", rows, headers)
		}
		headers = request(t, http.MethodGet, query+"&after_id="+strconv.Itoa(target), viewer, "", 200, &rows).Header()
		if len(rows) != 1 || rows[0].ID != tied || headers.Get("X-Next-Control-ID") != "" {
			t.Fatalf("expected the second legacy duplicate on the last page: %v, %v", rows, headers)
		}
		request(t, http.MethodGet, query+"&after_id="+strconv.Itoa(foreign), viewer, "", 200, &rows)
		if len(rows) != 0 {
			t.Fatalf("foreign control cursor returned records: %v", rows)
		}
		request(t, http.MethodGet, query+"&after_id=-1", viewer, "", 400, nil)
		for _, search := range []string{"100%_MATCHED", "LEGACY EVIDENCE", "Z-REVIEW"} {
			request(t, http.MethodGet, query+"&limit=50&status=failed&risk_level=high&search="+url.QueryEscape(search), viewer, "", 200, &rows)
			if len(rows) != 2 || rows[0].ID != target || rows[1].ID != tied {
				t.Fatalf("search %q did not match the whole tenant with both filters: %v", search, rows)
			}
		}
		for _, filter := range []string{"&status=passed", "&risk_level=medium"} {
			request(t, http.MethodGet, query+"&search=Z-REVIEW"+filter, viewer, "", 200, &rows)
			if len(rows) != 0 {
				t.Fatalf("filter %s was ignored: %v", filter, rows)
			}
		}
		request(t, http.MethodGet, query+"&search="+url.QueryEscape("100%Zmatched"), viewer, "", 200, &rows)
		if len(rows) != 0 {
			t.Fatalf("literal search returned nonmatching controls: %v", rows)
		}
		request(t, http.MethodGet, query+"&search="+url.QueryEscape("%"), viewer, "", 200, &rows)
		if len(rows) != 2 {
			t.Fatalf("percent matched as a wildcard: %v", rows)
		}

		update := fmt.Sprintf("%s/%d", path, target)
		request(t, http.MethodPatch, update, viewer, `{"assessment_status":"passed"}`, 403, nil)
		request(t, http.MethodPatch, update, admin, `{"assessment_status":"passed"}`, 200, nil)
		request(t, http.MethodGet, query+"&status=passed&search=Archive", viewer, "", 200, &rows)
		if len(rows) != 1 || rows[0].ID != target || rows[0].Reviewed == nil ||
			rows[0].Reviewer == nil || *rows[0].Reviewer != "fixture-admin" {
			t.Fatalf("updated review missing from the filtered list: %v", rows)
		}
		reviewed := *rows[0].Reviewed
		editor := token(1, "admin", "fixture-control-editor", false)
		request(t, http.MethodPatch, update, editor, `{"notes":"Retained evidence verified by the team"}`, 200, nil)
		request(t, http.MethodGet, query+"&status=passed&search=Archive", viewer, "", 200, &rows)
		if len(rows) != 1 || rows[0].Notes == nil || *rows[0].Notes != "Retained evidence verified by the team" ||
			rows[0].Status != "passed" || rows[0].Reviewer == nil || *rows[0].Reviewer != "fixture-admin" ||
			rows[0].Reviewed == nil || !rows[0].Reviewed.Equal(reviewed) {
			t.Fatalf("notes edit changed recorded review provenance: %v", rows)
		}
	})

	t.Run("framework notification receipts are scoped to the operator", func(t *testing.T) {
		const path = "/api/fce/notifications"
		create := func(tenant, created string, read bool) int {
			t.Helper()
			var id int
			if err := owner.QueryRow(`INSERT INTO fce_notifications (tenant_id,event_type,title,message,read,created_at)
				VALUES ($1,'receipt_fixture','Compliance review','Review ready',$2,NULLIF($3,'')::timestamp) RETURNING id`, tenant, read, created).Scan(&id); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`DELETE FROM fce_notifications WHERE id=$1`, id); err != nil {
					t.Error(err)
				}
			})
			return id
		}
		list := func(actor, query string) ([]int, map[int]bool, http.Header) {
			t.Helper()
			var rows []struct {
				ID   int
				Read bool
			}
			headers := request(t, http.MethodGet, path+query, actor, "", 200, &rows).Header()
			if headers.Get("Cache-Control") != "private, no-store" {
				t.Fatal("notification state was cacheable")
			}
			ids := make([]int, 0, len(rows))
			states := make(map[int]bool, len(rows))
			for _, row := range rows {
				ids = append(ids, row.ID)
				states[row.ID] = row.Read
			}
			return ids, states, headers
		}
		shown := create("1", "2035-01-01 10:00:00", false)
		legacy := create("1", "", true)
		foreign := create("2", "2035-01-01 10:00:00", false)
		ids, before, headers := list(viewer, "")
		if len(ids) < 2 || ids[0] != shown || ids[len(ids)-1] != legacy ||
			before[shown] || !before[legacy] || headers.Get("X-Can-Mark-Notifications") != "true" {
			t.Fatalf("unexpected initial notification state: rows=%v, headers=%v", ids, headers)
		}
		initialUnread, err := strconv.Atoi(headers.Get("X-Unread-Notification-Count"))
		if err != nil || initialUnread < 1 {
			t.Fatalf("missing unread total: %v", headers)
		}
		if _, visible := before[foreign]; visible {
			t.Fatal("viewer received another tenant's notification")
		}
		arrival := create("1", "2035-01-01 10:00:00", false)
		for _, invalid := range []string{`null`, `{"ids":null}`, `{"unknown":[]}`, `{"ids":[0]}`, `{"ids":[2147483648]}`} {
			request(t, http.MethodPatch, path+"/read", viewer, invalid, 400, nil)
		}
		request(t, http.MethodPatch, path+"/read", viewer, `{"ids":[]}`, 200, nil)
		if _, states, _ := list(viewer, ""); states[shown] || states[arrival] {
			t.Fatal("empty acknowledgement changed unread state")
		}
		mark := fmt.Sprintf(`{"ids":[%d,%d,%d]}`, shown, foreign, shown)
		request(t, http.MethodPatch, path+"/read", viewer, mark, 200, nil)
		request(t, http.MethodPatch, path+"/read", viewer, mark, 200, nil)
		if _, states, h := list(viewer, ""); !states[shown] || states[arrival] || !states[legacy] ||
			h.Get("X-Unread-Notification-Count") != strconv.Itoa(initialUnread) {
			t.Fatalf("acknowledgement changed unexpected items: %v, %v", states, h)
		}
		_, adminStates, _ := list(admin, "")
		_, foreignStates, _ := list(otherAdmin, "")
		if adminStates[shown] || foreignStates[foreign] {
			t.Fatal("one operator's acknowledgement affected another account")
		}
		var unscoped int
		if err := app.QueryRow(`SELECT (SELECT count(*) FROM fce_notifications)+(SELECT count(*) FROM fce_notification_receipts)`).Scan(&unscoped); err != nil || unscoped != 0 {
			t.Fatalf("unscoped runtime role read %d rows: %v", unscoped, err)
		}
		var shared bool
		if err := owner.QueryRow(`SELECT read FROM fce_notifications WHERE id=$1`, shown).Scan(&shared); err != nil || shared {
			t.Fatalf("acknowledgement changed the historical shared flag: %v", err)
		}

		var key struct {
			Secret string        `json:"key"`
			Record models.APIKey `json:"api_key"`
		}
		request(t, http.MethodPost, "/api/api-keys", admin, `{"label":"Framework inbox fixture","role":"viewer"}`, 200, &key)
		t.Cleanup(func() {
			request(t, http.MethodDelete, fmt.Sprintf("/api/api-keys/%d", key.Record.ID), admin, "", 200, nil)
		})
		if _, states, h := list(key.Secret, ""); h.Get("X-Can-Mark-Notifications") != "false" || states[shown] {
			t.Fatalf("machine credential received operator state: rows=%v, headers=%v", states, h)
		}
		request(t, http.MethodPatch, path+"/read", key.Secret, mark, 403, nil)

		t.Run("failed writes and reads are reported", func(t *testing.T) {
			if _, err := owner.Exec(`REVOKE INSERT ON fce_notification_receipts FROM xcloak_app`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`GRANT INSERT ON fce_notification_receipts TO xcloak_app; GRANT SELECT ON fce_notifications TO xcloak_app`); err != nil {
					t.Error(err)
				}
			})
			request(t, http.MethodPatch, path+"/read", admin, mark, 500, nil)
			if _, err := owner.Exec(`REVOKE SELECT ON fce_notifications FROM xcloak_app`); err != nil {
				t.Fatal(err)
			}
			request(t, http.MethodGet, path, viewer, "", 500, nil)
		})
		request(t, http.MethodPatch, path+"/read", admin, `{}`, 200, nil)
		if _, states, _ := list(admin, ""); !states[shown] || !states[arrival] {
			t.Fatalf("legacy mark-all left unread notifications: %v", states)
		}
		if _, states, _ := list(viewer, ""); states[arrival] {
			t.Fatal("legacy mark-all changed the viewer's unread notification")
		}

		if _, err := owner.Exec(`INSERT INTO fce_notifications (tenant_id,event_type,title,message,created_at)
			SELECT '1','receipt_page_fixture','Pagination review','Review ready',TIMESTAMP '2035-01-01 10:00:00'
			FROM generate_series(1,103)`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`DELETE FROM fce_notifications WHERE tenant_id='1' AND event_type='receipt_page_fixture'`); err != nil {
				t.Error(err)
			}
		})
		front, seen, h := list(viewer, "")
		cursor := h.Get("X-Next-Notification-ID")
		if len(front) != 100 || cursor != strconv.Itoa(front[99]) || h.Get("X-Unread-Notification-Count") != strconv.Itoa(initialUnread+103) {
			t.Fatalf("unexpected first page: %d rows, %v", len(front), h)
		}
		older, olderStates, h := list(viewer, "?before_id="+cursor)
		if len(older) < 6 || h.Get("X-Next-Notification-ID") != "" || !olderStates[shown] || !olderStates[legacy] {
			t.Fatalf("expected older rows, including the shared historical row: %v, %v", older, h)
		}
		if older[len(older)-1] != legacy {
			t.Fatal("an undated historical row did not sort last")
		}
		for _, id := range older {
			if _, duplicate := seen[id]; duplicate {
				t.Fatalf("notification %d appeared on both pages", id)
			}
		}
		request(t, http.MethodGet, path+"?before_id=-1", viewer, "", 400, nil)
		if items, _, _ := list(viewer, "?before_id="+strconv.Itoa(foreign)); len(items) != 0 {
			t.Fatal("foreign notification ID was accepted as a tenant cursor")
		}
	})

	t.Run("framework remediation records scoped transitions and review", func(t *testing.T) {
		const endpoint = "/api/fce/remediations"
		var framework struct {
			Code string `json:"framework_id"`
		}
		request(t, http.MethodPost, "/api/fce/frameworks", admin, `{"name":"Remediation workflow fixture"}`, 200, &framework)
		if framework.Code == "" {
			t.Fatal("missing framework ID")
		}
		t.Cleanup(func() {
			for _, table := range []string{"fce_notifications", "fce_remediations", "fce_controls", "fce_frameworks"} {
				if _, err := owner.Exec("DELETE FROM "+table+" WHERE tenant_id='1' AND framework_id=$1", framework.Code); err != nil {
					t.Error(err)
				}
			}
			if _, err := owner.Exec(`DELETE FROM fce_audit WHERE tenant_id='1' AND
				(object_id=$1 OR object_name IN ('Remediation control fixture','Remediation task fixture','Cancelled task fixture','Page task'))`, framework.Code); err != nil {
				t.Error(err)
			}
		})
		request(t, http.MethodPost, "/api/fce/controls", admin,
			fmt.Sprintf(`{"framework_id":%q,"control_id":"REVIEW-1","name":"Remediation control fixture"}`, framework.Code), 201, nil)
		today := time.Now().UTC().Format(time.DateOnly)
		taskBody := func(control, title, date string) string {
			return fmt.Sprintf(`{"framework_id":%q,"control_id":%q,"control_name":"Caller supplied title",
				"title":%q,"priority":"high","assigned_to":"Pilot operator","due_date":%q,"notes":"Initial notes"}`, framework.Code, control, title, date)
		}
		payload := taskBody("REVIEW-1", "Remediation task fixture", today)
		request(t, http.MethodPost, endpoint, viewer, payload, 403, nil)
		request(t, http.MethodPost, endpoint, otherAdmin, payload, 404, nil)
		request(t, http.MethodPost, endpoint, admin, taskBody("MISSING", "Remediation task fixture", today), 404, nil)
		request(t, http.MethodPost, endpoint, admin, taskBody("REVIEW-1", "Remediation task fixture", "2025-02-29"), 400, nil)
		var created struct{ ID int }
		request(t, http.MethodPost, endpoint, admin, payload, 200, &created)
		if created.ID <= 0 {
			t.Fatal("no remediation receipt")
		}
		path := fmt.Sprintf("%s/%d", endpoint, created.ID)
		list := endpoint + "?framework_id=" + framework.Code
		type task struct {
			ID          int
			Status      string
			Revision    int
			ControlName string  `json:"control_name"`
			DueDate     *string `json:"due_date"`
			Notes       *string
			VerifiedBy  *string    `json:"verified_by"`
			VerifiedAt  *time.Time `json:"verified_at"`
			ClosedAt    *time.Time `json:"closed_at"`
			Allowed     []string   `json:"allowed_statuses"`
			Overdue     bool
		}
		readTask := func() task {
			t.Helper()
			var tasks []task
			request(t, http.MethodGet, list, viewer, "", 200, &tasks)
			for _, item := range tasks {
				if item.ID == created.ID {
					return item
				}
			}
			t.Fatalf("task not found in list: %+v", tasks)
			return task{}
		}
		initial := readTask()
		if initial.Status != "open" || initial.Revision != 0 || initial.Overdue || initial.DueDate == nil || *initial.DueDate != today ||
			initial.ControlName != "Remediation control fixture" || !slices.Equal(initial.Allowed, []string{"in_progress", "cancelled"}) {
			t.Fatalf("incorrect task initial state: %+v", initial)
		}
		request(t, http.MethodPatch, path, admin, `{"status":"closed","expected_revision":0}`, 409, nil)
		request(t, http.MethodPatch, path, admin, `{"status":"invented"}`, 400, nil)
		request(t, http.MethodPatch, path, admin, `{"verified_by":"forged account"}`, 400, nil)
		request(t, http.MethodPatch, path, otherAdmin, `{"status":"in_progress"}`, 404, nil)
		request(t, http.MethodPatch, path, viewer, `{"status":"in_progress"}`, 403, nil)
		var foreign []task
		request(t, http.MethodGet, list, otherAdmin, "", 200, &foreign)
		var unscoped int
		if err := app.QueryRow(`SELECT count(*) FROM fce_remediations`).Scan(&unscoped); err != nil || unscoped != 0 || len(foreign) != 0 {
			t.Fatalf("tenant scope returned unexpected records: %d %v %+v", unscoped, err, foreign)
		}

		transition := func(status string, before int, expected int) {
			t.Helper()
			request(t, http.MethodPatch, path, admin, fmt.Sprintf(`{"status":%q,"expected_revision":%d,"verified_by":"forged account"}`, status, before), expected, nil)
		}
		transition("in_progress", 0, 200)
		transition("cancelled", 0, 409)
		request(t, http.MethodPatch, path, admin, `{"priority":"medium","due_date":"","notes":"","expected_revision":1}`, 200, nil)
		edited := readTask()
		if edited.Revision != 2 || edited.DueDate != nil || edited.Notes != nil {
			t.Fatalf("edited fields did not clear: %+v", edited)
		}
		transition("in_review", 2, 200)
		func() {
			if _, err := owner.Exec(`REVOKE INSERT ON fce_audit FROM xcloak_app`); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := owner.Exec(`GRANT INSERT ON fce_audit TO xcloak_app`); err != nil {
					t.Error(err)
				}
			}()
			transition("verified", 3, 500)
			item := readTask()
			if item.Status != "in_review" || item.Revision != 3 || item.VerifiedAt != nil {
				t.Fatalf("failed audit changed task: %+v", item)
			}
			var notifications int
			if err := owner.QueryRow(`SELECT count(*) FROM fce_notifications WHERE tenant_id='1' AND framework_id=$1 AND event_type='remediation_status_changed'`, framework.Code).Scan(&notifications); err != nil || notifications != 2 {
				t.Fatalf("failed transition emitted notification: %d %v", notifications, err)
			}
		}()

		transition("verified", 3, 200)
		verified := readTask()
		if verified.Status != "verified" || verified.Revision != 4 || verified.VerifiedAt == nil || verified.VerifiedBy == nil ||
			*verified.VerifiedBy != "fixture-admin" || verified.ClosedAt != nil || !slices.Contains(verified.Allowed, "closed") {
			t.Fatalf("invalid recorded verification: %+v", verified)
		}
		transition("verified", 4, 200)
		if readTask().Revision != 4 {
			t.Fatal("same-state retry changed the task revision")
		}
		transition("closed", 4, 200)
		closed := readTask()
		if closed.Revision != 5 || closed.ClosedAt == nil || closed.VerifiedAt == nil ||
			!closed.VerifiedAt.Equal(*verified.VerifiedAt) || !slices.Equal(closed.Allowed, []string{"open"}) {
			t.Fatalf("closure lost its review record: %+v", closed)
		}

		yesterday := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
		var cancelled struct{ ID int }
		request(t, http.MethodPost, endpoint, admin, taskBody("REVIEW-1", "Cancelled task fixture", yesterday), 200, &cancelled)
		var dashboard struct {
			Overdue int `json:"overdue_count"`
		}
		request(t, http.MethodGet, "/api/fce/dashboard", viewer, "", 200, &dashboard)
		if dashboard.Overdue != 1 {
			t.Fatalf("late open task was not counted: %+v", dashboard)
		}
		request(t, http.MethodPatch, fmt.Sprintf("%s/%d", endpoint, cancelled.ID), admin, `{"status":"cancelled","expected_revision":0}`, 200, nil)
		var analytics struct {
			Total     int `json:"total_remediations"`
			Closed    int `json:"closed_remediations"`
			Cancelled int `json:"cancelled_remediations"`
			Overdue   int `json:"overdue_remediations"`
			Progress  int `json:"remediation_progress"`
		}
		request(t, http.MethodGet, "/api/fce/analytics", viewer, "", 200, &analytics)
		if analytics.Total != 2 || analytics.Closed != 1 || analytics.Cancelled != 1 || analytics.Overdue != 0 || analytics.Progress != 100 {
			t.Fatalf("incorrect closure metrics: %+v", analytics)
		}
		transition("open", 5, 200)
		reopened := readTask()
		if reopened.ClosedAt != nil || reopened.VerifiedAt != nil || reopened.VerifiedBy != nil || reopened.Revision != 6 {
			t.Fatalf("reopened task kept current closure or verification: %+v", reopened)
		}
		var counts struct {
			Findings     int `json:"open_findings"`
			Remediations int `json:"open_remediations"`
			Progress     int `json:"remediation_progress"`
		}
		request(t, http.MethodGet, "/api/exe/compliance", viewer, "", 200, &counts)
		request(t, http.MethodGet, "/api/sme/compliance", viewer, "", 200, &counts)
		if counts.Findings != 1 || counts.Remediations != 1 || counts.Progress != 0 {
			t.Fatalf("dashboard rollups lost scoped task: %+v", counts)
		}

		if _, err := owner.Exec(`INSERT INTO fce_remediations (tenant_id,remediation_id,framework_id,control_id,control_name,title,status,verification_status,verified_by,closed_at,created_by)
			VALUES ('1','LEGACY-REVIEW',$1,'REVIEW-1','Fixture','Legacy task','verified','verified','legacy string',NOW(),'fixture')`, framework.Code); err != nil {
			t.Fatal(err)
		}
		var older []task
		request(t, http.MethodGet, list+"&status=verified", viewer, "", 200, &older)
		if len(older) != 1 || older[0].VerifiedBy != nil || older[0].ClosedAt != nil || !slices.Equal(older[0].Allowed, []string{"in_progress"}) {
			t.Fatalf("legacy task appears to have a recorded review: %+v", older)
		}
		if _, err := owner.Exec(`INSERT INTO fce_remediations (tenant_id,remediation_id,framework_id,control_id,control_name,title,status,priority,due_date,created_by)
			SELECT '1','REMED-PAGE-'||n,$1,'REVIEW-1','Fixture','Page task','open','high',$2::date,'fixture'
			FROM generate_series(1,101) n`, framework.Code, today); err != nil {
			t.Fatal(err)
		}
		res := request(t, http.MethodGet, list+"&status=open", viewer, "", 200, &older)
		cursor := res.Header().Get("X-Next-Remediation-ID")
		if len(older) != 100 || cursor == "" {
			t.Fatalf("missing remediation page: %d", len(older))
		}
		last := older[len(older)-1].ID
		request(t, http.MethodPatch, fmt.Sprintf("%s/%d", endpoint, last), admin, `{"status":"cancelled","expected_revision":0}`, 200, nil)
		res = request(t, http.MethodGet, list+"&status=open&before_id="+cursor, viewer, "", 200, &older)
		if len(older) != 2 || older[0].ID <= last || res.Header().Get("X-Next-Remediation-ID") != "" {
			t.Fatalf("incorrect remediation cursor: %+v", older)
		}
	})

	t.Run("Compliance schedules deliver scoped PDF once and record SMTP and portal outcomes", func(t *testing.T) {
		app.SetMaxOpenConns(4)
		t.Cleanup(func() { app.SetMaxOpenConns(1) })
		t.Setenv("SMTP_HOST", "")
		t.Setenv("RPE_REPORT_DELIVERY_ENABLED", "true")
		address, messages, smtpMode := startReportSMTPFixture(t)
		_, port, _ := net.SplitHostPort(address)
		// These report tables retain their records when the general tenant fixture is reset.
		if _, err := owner.Exec(`TRUNCATE rpe_schedules,rpe_deliveries,rpe_exports,rpe_executions,rpe_reports,rpe_templates,
			rpe_notification_receipts,rpe_notifications,rpe_audit`); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(`INSERT INTO tenant_smtp_configs (tenant_id,host,port,from_addr,tls)
			VALUES (1,'127.0.0.1',$1,'reports@example.test',false)`, port); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(`INSERT INTO rpe_reports (tenant_id,report_id,name) VALUES
			('1','RPE-TEST','Tenant summary'),('2','RPE-PRIVATE','Other tenant summary')`); err != nil {
			t.Fatal(err)
		}
		const path = "/api/rpe/schedules"
		const email = `{"report_id":"RPE-TEST","report_name":"Spoofed","frequency":"one_time","delivery_method":"email","recipients":"[\"alpha@example.test\",\"beta@example.test\",\"alpha@example.test\"]","export_format":"pdf"}`
		var options struct {
			CanManage bool `json:"can_manage"`
		}
		request(t, http.MethodGet, "/api/rpe/schedule-options", viewer, "", 200, &options)
		if options.CanManage {
			t.Fatal("viewer should not see schedule controls")
		}
		request(t, http.MethodGet, "/api/rpe/schedule-options", admin, "", 200, &options)
		if !options.CanManage {
			t.Fatal("administrator missing schedule controls")
		}
		request(t, http.MethodPost, path, viewer, email, 403, nil)
		request(t, http.MethodPost, path, admin, strings.Replace(email, "RPE-TEST", "RPE-PRIVATE", 1), 404, nil)
		request(t, http.MethodPost, path, admin, strings.Replace(email, `"email"`, `"webhook"`, 1), 400, nil)
		request(t, http.MethodPost, path, admin, strings.Replace(email, "one_time", "fortnightly", 1), 400, nil)
		request(t, http.MethodPost, path, admin, strings.ReplaceAll(email, "@example.test", ""), 400, nil)
		request(t, http.MethodPost, path, admin, strings.Replace(email, `{"report_id"`, `{"status":"completed","report_id"`, 1), 400, nil)
		type scheduleRow struct {
			ID           int        `json:"id"`
			ScheduleID   string     `json:"schedule_id"`
			Name         string     `json:"report_name"`
			Status       string     `json:"status"`
			Delivery     string     `json:"last_delivery_status"`
			Error        string     `json:"last_delivery_error"`
			Execution    string     `json:"last_execution_id"`
			Started      *time.Time `json:"last_delivery_started_at"`
			Finished     *time.Time `json:"last_delivery_finished_at"`
			MessageID    string     `json:"last_smtp_message_id"`
			Recipients   string     `json:"recipients"`
			WebhookURL   *string    `json:"webhook_url"`
			Next         *time.Time `json:"next_run_at"`
			RunCount     int        `json:"run_count"`
			SuccessCount int        `json:"success_count"`
			FailureCount int        `json:"failure_count"`
		}
		create := func(body string) scheduleRow {
			t.Helper()
			var row scheduleRow
			request(t, http.MethodPost, path, admin, body, 200, &row)
			if row.ID < 1 || row.ScheduleID == "" {
				t.Fatalf("invalid schedule identity: %+v", row)
			}
			return row
		}
		due := func(row scheduleRow) {
			t.Helper()
			if _, err := owner.Exec(`UPDATE rpe_schedules SET next_run_at=(now() AT TIME ZONE 'UTC')-interval '1 minute' WHERE id=$1`, row.ID); err != nil {
				t.Fatal(err)
			}
		}
		list := func(id int) scheduleRow {
			t.Helper()
			var rows []scheduleRow
			request(t, http.MethodGet, path, viewer, "", 200, &rows)
			for _, row := range rows {
				if row.ID == id {
					return row
				}
			}
			t.Fatalf("schedule %d missing: %+v", id, rows)
			return scheduleRow{}
		}
		checkDeliveryNotification := func(scheduleID, eventType, title string) {
			t.Helper()
			var count int
			var actualType, actualTitle string
			if err := owner.QueryRow(`SELECT count(*),COALESCE(max(n.event_type),''),COALESCE(max(n.title),'')
				FROM rpe_notifications n JOIN rpe_deliveries d ON d.tenant_id=n.tenant_id AND d.id=n.delivery_attempt_id
				WHERE n.tenant_id='1' AND d.schedule_id=$1`, scheduleID).Scan(&count, &actualType, &actualTitle); err != nil ||
				count != 1 || actualType != eventType || actualTitle != title {
				t.Fatalf("schedule %s recorded %d notifications (%q, %q): %v", scheduleID, count, actualType, actualTitle, err)
			}
		}
		first := create(email)
		const legacyWebhook = "https://relay.example.test/legacy-fixture-token"
		if _, err := owner.Exec(`UPDATE rpe_schedules SET webhook_url=$1 WHERE id=$2`, legacyWebhook, first.ID); err != nil {
			t.Fatal(err)
		}
		if row := list(first.ID); row.Recipients != "[]" || row.WebhookURL != nil {
			t.Fatal("viewer received schedule destinations")
		}
		var managed []scheduleRow
		response := request(t, http.MethodGet, path, admin, "", 200, &managed)
		if response.Header().Get("Cache-Control") != "private, no-store" || len(managed) != 1 ||
			managed[0].Recipients != `["alpha@example.test","beta@example.test"]` ||
			managed[0].WebhookURL == nil || *managed[0].WebhookURL != legacyWebhook {
			t.Fatal("manager did not receive an uncached schedule configuration")
		}
		draft := create(strings.Replace(email, `{"report_id"`, `{"status":"paused","report_id"`, 1))
		if draft.Status != "paused" {
			t.Fatalf("created schedule status = %q, want paused", draft.Status)
		}
		due(draft)
		services.RunDueRPESchedules()
		if row := list(draft.ID); row.RunCount != 0 || row.Delivery != "" || row.Status != "paused" {
			t.Fatalf("a schedule created paused was claimed: %+v", row)
		}
		request(t, http.MethodDelete, fmt.Sprintf("%s/%d", path, draft.ID), admin, "", 200, nil)
		firstURL := fmt.Sprintf("%s/%d", path, first.ID)
		request(t, http.MethodPatch, firstURL, viewer, `{"status":"paused"}`, 403, nil)
		request(t, http.MethodPatch, firstURL, otherAdmin, `{"status":"paused"}`, 404, nil)
		request(t, http.MethodDelete, firstURL, otherAdmin, "", 404, nil)
		request(t, http.MethodPatch, firstURL, admin, `{"status":"paused"}`, 200, nil)
		due(first)
		services.RunDueRPESchedules()
		if row := list(first.ID); row.RunCount != 0 || row.Status != "paused" {
			t.Fatalf("paused schedule executed: %+v", row)
		}
		request(t, http.MethodPatch, firstURL, admin, `{"status":"active","run_at":"`+time.Now().Add(time.Minute).Format(time.RFC3339)+`"}`, 200, nil)
		if row := list(first.ID); row.Next == nil || time.Until(*row.Next) < 35*time.Second || time.Until(*row.Next) > 75*time.Second {
			t.Fatalf("one-time schedule lost its timezone: %+v", row)
		}
		due(first)
		portal := create(`{"report_id":"RPE-TEST","frequency":"daily","delivery_method":"download_portal","export_format":"json"}`)
		due(portal)
		t.Run("recovery hold preserves due email and portal reports", func(t *testing.T) {
			t.Setenv("RPE_REPORT_DELIVERY_ENABLED", "false")
			services.RunDueRPESchedules()
			for _, id := range []int{first.ID, portal.ID} {
				if row := list(id); row.RunCount != 0 || row.Delivery != "" || row.Next == nil || row.Next.After(time.Now()) {
					t.Errorf("held schedule ran or lost its due time: %+v", row)
				}
			}
			select {
			case <-messages:
				t.Fatal("the relay received a held report")
			default:
			}
		})
		skippedOnce := create(email)
		skippedDaily := create(`{"report_id":"RPE-TEST","frequency":"daily","delivery_method":"download_portal","export_format":"json"}`)
		overdue := time.Now().UTC().Truncate(24 * time.Hour).Add(-5*24*time.Hour + 4*time.Hour + 15*time.Minute)
		if _, err := owner.Exec(`UPDATE rpe_schedules SET next_run_at=$1 WHERE id IN ($2,$3)`, overdue, skippedOnce.ID, skippedDaily.ID); err != nil {
			t.Fatal(err)
		}
		skipPayload := fmt.Sprintf(`{"run_at":%q}`, overdue.Format(time.RFC3339))
		skipOnceURL := fmt.Sprintf("%s/%d/skip-overdue", path, skippedOnce.ID)
		skipDailyURL := fmt.Sprintf("%s/%d/skip-overdue", path, skippedDaily.ID)
		request(t, http.MethodPost, skipOnceURL, viewer, skipPayload, 403, nil)
		request(t, http.MethodPost, skipOnceURL, otherAdmin, skipPayload, 404, nil)
		request(t, http.MethodPost, skipOnceURL, admin, skipPayload, 200, nil)
		request(t, http.MethodPost, skipOnceURL, admin, skipPayload, 409, nil)
		request(t, http.MethodPatch, fmt.Sprintf("%s/%d", path, skippedOnce.ID), admin, `{"status":"active"}`, 400, nil)
		request(t, http.MethodPost, skipDailyURL, admin, skipPayload, 200, nil)
		if row := list(skippedOnce.ID); row.Status != "skipped" || row.Next != nil || row.RunCount != 0 {
			t.Fatalf("one-time skip did not close the schedule without delivery: %+v", row)
		}
		if row := list(skippedDaily.ID); row.Status != "active" || row.Next == nil || !row.Next.After(time.Now()) ||
			row.Next.Sub(overdue)%(24*time.Hour) != 0 || row.RunCount != 0 {
			t.Fatalf("recurring skip did not keep the original cadence: %+v", row)
		}
		var workers sync.WaitGroup
		for range 2 {
			workers.Add(1)
			go func() { defer workers.Done(); services.RunDueRPESchedules() }()
		}
		workers.Wait()
		services.RunDueRPESchedules()

		var skippedDeliveries, skipAudits int
		if err := owner.QueryRow(`SELECT count(*) FROM rpe_deliveries WHERE tenant_id='1' AND schedule_id IN ($1,$2)`,
			skippedOnce.ScheduleID, skippedDaily.ScheduleID).Scan(&skippedDeliveries); err != nil || skippedDeliveries != 0 {
			t.Fatalf("skipped schedules recorded %d deliveries: %v", skippedDeliveries, err)
		}
		if err := owner.QueryRow(`SELECT count(*) FROM rpe_audit WHERE tenant_id='1' AND action='schedule_overdue_skipped'
			AND object_id IN ($1,$2) AND actor='fixture-admin'`, skippedOnce.ScheduleID, skippedDaily.ScheduleID).Scan(&skipAudits); err != nil || skipAudits != 2 {
			t.Fatalf("expected two Compliance skip audit records, got %d: %v", skipAudits, err)
		}
		request(t, http.MethodDelete, fmt.Sprintf("%s/%d", path, skippedOnce.ID), admin, "", 200, nil)
		request(t, http.MethodDelete, fmt.Sprintf("%s/%d", path, skippedDaily.ID), admin, "", 200, nil)

		row := list(first.ID)
		if row.Name != "Tenant summary" || row.Status != "completed" || row.Delivery != "smtp_accepted" || row.Execution == "" ||
			row.RunCount != 1 || row.SuccessCount != 1 || row.FailureCount != 0 || row.Next != nil {
			t.Fatalf("incorrect email schedule result: %+v", row)
		}
		checkDeliveryNotification(first.ScheduleID, "scheduled_completed", "Report Accepted by SMTP")
		var captured smtpReportMessage
		select {
		case captured = <-messages:
		case <-time.After(2 * time.Second):
			t.Fatal("SMTP fixture received no message")
		}
		if !slices.Equal(captured.recipients, []string{"<alpha@example.test>", "<beta@example.test>"}) {
			t.Fatalf("unexpected SMTP recipients: %v", captured.recipients)
		}
		message, err := mail.ReadMessage(bytes.NewReader(captured.data))
		if err != nil {
			t.Fatal(err)
		}
		if row.Started == nil || row.Finished == nil || row.Finished.Before(*row.Started) ||
			row.MessageID == "" || row.MessageID != message.Header.Get("Message-ID") {
			t.Fatalf("Compliance schedule did not expose matching SMTP evidence: %+v", row)
		}
		media, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
		if err != nil || media != "multipart/mixed" || message.Header.Get("To") != "undisclosed-recipients:;" {
			t.Fatalf("invalid message MIME headers: %v %v", message.Header, err)
		}
		parts := multipart.NewReader(message.Body, params["boundary"])
		if _, err := parts.NextPart(); err != nil {
			t.Fatal(err)
		}
		attachment, err := parts.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		pdf, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, attachment))
		if err != nil || attachment.FileName() != "xcloak-report.pdf" || !bytes.HasPrefix(pdf, []byte("%PDF-")) {
			t.Fatalf("invalid attachment: %q, %d bytes, %v", attachment.FileName(), len(pdf), err)
		}
		pdfPath := "/api/rpe/download/" + row.Execution
		export := request(t, http.MethodGet, pdfPath, viewer, "", 200, nil)
		request(t, http.MethodGet, pdfPath, otherAdmin, "", 404, nil)
		if export.Header().Get("Content-Type") != "application/pdf" || !bytes.Equal(export.Body.Bytes(), pdf) {
			t.Fatal("download differs from the SMTP PDF attachment")
		}
		request(t, http.MethodPatch, firstURL, admin, `{"status":"active"}`, 400, nil)

		row = list(portal.ID)
		if row.Delivery != "available" || row.Next == nil || time.Until(*row.Next) < 23*time.Hour || row.RunCount != 1 ||
			row.MessageID != "" || row.Finished == nil {
			t.Fatalf("incorrect portal schedule result: %+v", row)
		}
		checkDeliveryNotification(portal.ScheduleID, "scheduled_completed", "Scheduled Report Available")
		var summary struct {
			Metrics map[string]*float64 `json:"key_metrics"`
		}
		request(t, http.MethodGet, "/api/rpe/download/"+row.Execution, admin, "", 200, &summary)
		var expected int
		if err := owner.QueryRow(`SELECT count(*) FROM alerts
			WHERE tenant_id=1 AND created_at >= (now() AT TIME ZONE 'UTC')-interval '30 days'`).Scan(&expected); err != nil {
			t.Fatal(err)
		}
		actual := summary.Metrics["total_alerts_30d"]
		if actual == nil || int(*actual) != expected {
			t.Fatalf("tenant report alert count incorrect: got %v, want %d", summary.Metrics, expected)
		}

		for mode, expectedOutcome := range []string{"failed", "unconfirmed"} {
			smtpMode.Store(int32(mode + 1))
			failure := create(email)
			due(failure)
			services.RunDueRPESchedules()
			services.RunDueRPESchedules()
			row = list(failure.ID)
			if row.Delivery != expectedOutcome || row.Execution == "" || row.FailureCount != 1 || row.RunCount != 1 {
				t.Fatalf("unexpected SMTP outcome for mode %d: %+v", mode+1, row)
			}
			if expectedOutcome == "failed" {
				checkDeliveryNotification(failure.ScheduleID, "report_failed", "Scheduled Report Failed")
			} else {
				checkDeliveryNotification(failure.ScheduleID, "report_unconfirmed", "Report Delivery Unconfirmed")
			}
			select {
			case captured := <-messages:
				message, err := mail.ReadMessage(bytes.NewReader(captured.data))
				if err != nil || row.MessageID == "" || message.Header.Get("Message-ID") != row.MessageID || row.Finished == nil {
					t.Fatalf("SMTP outcome %s lost its delivery evidence: %v", expectedOutcome, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("SMTP fixture did not receive the test attempt")
			}
		}
		if _, err := owner.Exec(`DELETE FROM tenant_smtp_configs WHERE tenant_id=1`); err != nil {
			t.Fatal(err)
		}
		missing := create(email)
		due(missing)
		services.RunDueRPESchedules()
		row = list(missing.ID)
		if row.Delivery != "failed" || row.Error != "No SMTP server is configured" || row.Execution == "" ||
			row.FailureCount != 1 || row.MessageID != "" {
			t.Fatalf("incorrect missing SMTP result: %+v", row)
		}
		t.Run("worker recovery uses the evidence recorded before interruption", func(t *testing.T) {
			if _, err := owner.Exec(`UPDATE rpe_deliveries SET status='running',started_at=now()-interval '6 minutes',
				finished_at=NULL,error_message=NULL WHERE tenant_id='1' AND schedule_id IN ($1,$2,$3)`,
				portal.ScheduleID, first.ScheduleID, missing.ScheduleID); err != nil {
				t.Fatal(err)
			}
			if _, err := owner.Exec(`UPDATE rpe_schedules SET success_count=0,failure_count=0 WHERE id IN ($1,$2,$3)`,
				portal.ID, first.ID, missing.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := owner.Exec(`UPDATE rpe_schedules SET delivery_method='email' WHERE id=$1`, portal.ID); err != nil {
				t.Fatal(err)
			}
			interruptedPortal := create(`{"report_id":"RPE-TEST","frequency":"daily","delivery_method":"download_portal","export_format":"pdf"}`)
			if _, err := owner.Exec(`INSERT INTO rpe_deliveries (tenant_id,schedule_id,due_at,started_at,delivery_method)
				VALUES ('1',$1,now()-interval '6 minutes',now()-interval '6 minutes','download_portal')`,
				interruptedPortal.ScheduleID); err != nil {
				t.Fatal(err)
			}

			services.RunDueRPESchedules()
			services.RunDueRPESchedules()
			if row := list(portal.ID); row.Delivery != "available" || row.Execution == "" || row.Finished == nil ||
				row.Error != "" || row.SuccessCount != 1 || row.FailureCount != 0 {
				t.Fatalf("recovery lost a committed portal artifact after the schedule was edited: %+v", row)
			}
			if row := list(first.ID); row.Delivery != "unconfirmed" || row.MessageID == "" ||
				row.SuccessCount != 0 || row.FailureCount != 1 {
				t.Fatalf("recovery lost the unresolved SMTP attempt: %+v", row)
			}
			if row := list(missing.ID); row.Delivery != "failed" || row.Execution == "" || row.MessageID != "" ||
				row.Error != "Worker stopped before starting SMTP delivery" || row.FailureCount != 1 {
				t.Fatalf("recovery misclassified an email interrupted before SMTP: %+v", row)
			}
			if row := list(interruptedPortal.ID); row.Delivery != "failed" || row.Execution != "" ||
				row.Error != "Worker stopped before saving the report" || row.FailureCount != 1 {
				t.Fatalf("recovery misclassified an unsaved portal report: %+v", row)
			}
			checkDeliveryNotification(interruptedPortal.ScheduleID, "report_failed", "Scheduled Report Failed")
			checkDeliveryNotification(first.ScheduleID, "scheduled_completed", "Report Accepted by SMTP")
			request(t, http.MethodDelete, fmt.Sprintf("%s/%d", path, interruptedPortal.ID), admin, "", 200, nil)
		})
		select {
		case duplicate := <-messages:
			t.Fatalf("duplicate SMTP message: %v", duplicate.recipients)
		default:
		}
		request(t, http.MethodDelete, firstURL, admin, "", 200, nil)
		request(t, http.MethodDelete, firstURL, admin, "", 404, nil)
		request(t, http.MethodGet, pdfPath, admin, "", 200, nil)
	})

	t.Run("Report builder uses the saved layout for preview manual and scheduled exports", func(t *testing.T) {
		const reports = "/api/rpe/reports"
		const templates = "/api/rpe/templates"
		const previewPath = "/api/rpe/preview"
		const layout = `{"sections":["incidents","alerts","summary"],"period_days":7,"company":"Pilot Company","accent":"#235671"}`
		t.Cleanup(func() {
			_, _ = owner.Exec(`DELETE FROM alerts WHERE rule_name IN
				('Builder current','Builder outside window','Builder separate tenant')`)
		})
		const definition = `{"name":"Weekly review","layout":` + layout + `}`
		if _, err := owner.Exec(`INSERT INTO rpe_templates (tenant_id,template_id,name,is_builtin)
			VALUES ('2','PRIVATE-TEMPLATE','Other tenant template',false),('1','BUILTIN-TEMPLATE','Built-in fixture',true);
			INSERT INTO alerts (tenant_id,agent_id,severity,rule_name,created_at) VALUES
			(1,1,'high','Builder current',(now() AT TIME ZONE 'UTC')-interval '2 days'),
			(1,1,'critical','Builder outside window',(now() AT TIME ZONE 'UTC')-interval '8 days'),
			(2,3,'critical','Builder separate tenant',(now() AT TIME ZONE 'UTC')-interval '2 days')`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPost, previewPath, viewer, definition, 403, nil)
		request(t, http.MethodPost, reports, viewer, definition, 403, nil)
		request(t, http.MethodPost, templates, viewer, definition, 403, nil)
		for _, invalid := range []string{
			`{"sections":["summary"],"period_days":7}`,
			`{"sections":["alerts","alerts"],"period_days":30}`,
			`{"sections":["alerts"],"period_days":365}`,
			`{"sections":["external"],"period_days":7}`,
			`{"sections":["alerts"],"period_days":7,"accent":"bad"}`,
		} {
			request(t, http.MethodPost, previewPath, admin, `{"layout":`+invalid+`}`, 400, nil)
			request(t, http.MethodPost, reports, admin, `{"name":"Invalid","layout":`+invalid+`}`, 400, nil)
		}
		request(t, http.MethodPost, reports, admin, `{"name":"Other","template_id":"PRIVATE-TEMPLATE"}`, 404, nil)

		type previewResponse struct {
			Title      string             `json:"title"`
			Company    string             `json:"company"`
			Accent     string             `json:"accent"`
			Period     int                `json:"period_days"`
			Summary    string             `json:"executive_summary"`
			KeyMetrics map[string]float64 `json:"key_metrics"`
			Sections   []struct {
				Key string `json:"key"`
			} `json:"sections"`
		}
		check := func(t *testing.T, out previewResponse) {
			t.Helper()
			if out.Title != "Weekly review" || out.Company != "Pilot Company" || out.Accent != "#235671" || out.Period != 7 ||
				len(out.Sections) != 3 || out.Sections[0].Key != "incidents" || out.Sections[1].Key != "alerts" || out.Sections[2].Key != "summary" {
				t.Fatalf("unexpected layout: %+v", out)
			}
			if _, ok := out.KeyMetrics["open_vulns"]; ok || strings.Contains(out.Summary, "vulnerabilities") {
				t.Fatalf("excluded vulnerability metrics appeared: %+v", out)
			}
			var expected int
			if err := owner.QueryRow(`SELECT count(*) FROM alerts
				WHERE tenant_id=1 AND created_at BETWEEN (now() AT TIME ZONE 'UTC')-interval '7 days' AND now() AT TIME ZONE 'UTC'`).Scan(&expected); err != nil {
				t.Fatal(err)
			}
			if n, ok := out.KeyMetrics["total_alerts_7d"]; !ok || int(n) != expected {
				t.Fatalf("tenant alert count incorrect: got %+v, want %d", out.KeyMetrics, expected)
			}
		}
		var before, after int
		if err := owner.QueryRow(`SELECT count(*) FROM rpe_executions`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		var preview previewResponse
		request(t, http.MethodPost, previewPath, admin, definition, 200, &preview)
		check(t, preview)
		if err := owner.QueryRow(`SELECT count(*) FROM rpe_executions`).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if before != after {
			t.Fatal("preview wrote an execution")
		}

		var template struct {
			ID         int    `json:"id"`
			TemplateID string `json:"template_id"`
		}
		request(t, http.MethodPost, templates, admin, definition, 200, &template)
		var report struct {
			ID       int    `json:"id"`
			ReportID string `json:"report_id"`
		}
		request(t, http.MethodPost, reports, admin, `{"name":"Weekly review","template_id":"`+template.TemplateID+`"}`, 200, &report)
		if report.ID == 0 || report.ReportID == "" {
			t.Fatalf("report not stored: %+v", report)
		}
		var saved []struct {
			ReportID string `json:"report_id"`
			Layout   struct {
				Period int `json:"period_days"`
			} `json:"layout"`
		}
		request(t, http.MethodGet, reports, viewer, "", 200, &saved)
		found := false
		for _, item := range saved {
			if item.ReportID == report.ReportID && item.Layout.Period == 7 {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("layout missing from report library: %+v", saved)
		}
		templatePath := fmt.Sprintf("%s/%d", templates, template.ID)
		request(t, http.MethodDelete, templatePath, otherAdmin, "", 404, nil)
		request(t, http.MethodDelete, templatePath, admin, "", 200, nil)
		reportPath := fmt.Sprintf("%s/%d", reports, report.ID)
		request(t, http.MethodPatch, reportPath, otherAdmin, `{"name":"Unauthorized"}`, 404, nil)
		generate := "/api/rpe/generate/" + report.ReportID
		request(t, http.MethodPost, generate, viewer, `{}`, 403, nil)
		var generation struct {
			URL string `json:"download_url"`
		}
		request(t, http.MethodPost, generate, admin, `{"format":"json"}`, 200, &generation)
		var manual previewResponse
		request(t, http.MethodGet, generation.URL, viewer, "", 200, &manual)
		check(t, manual)
		request(t, http.MethodPost, generate, admin, `{"format":"csv"}`, 200, &generation)
		csv := request(t, http.MethodGet, generation.URL, viewer, "", 200, nil).Body.String()
		if !strings.HasPrefix(csv, "section,metric,value\nincidents,") || !strings.Contains(csv, "alerts,total_alerts_7d,") ||
			!strings.Contains(csv, "summary,summary,") || strings.Contains(csv, "open_vulns") {
			t.Fatalf("unexpected CSV layout: %s", csv)
		}

		var schedule struct {
			ID int `json:"id"`
		}
		request(t, http.MethodPost, "/api/rpe/schedules", admin,
			`{"report_id":"`+report.ReportID+`","delivery_method":"download_portal","frequency":"daily","export_format":"json"}`, 200, &schedule)
		if _, err := owner.Exec(`UPDATE rpe_schedules SET next_run_at=(now() AT TIME ZONE 'UTC')-interval '1 minute' WHERE id=$1`, schedule.ID); err != nil {
			t.Fatal(err)
		}
		services.RunDueRPESchedules()
		var execution string
		if err := owner.QueryRow(`SELECT d.execution_id FROM rpe_deliveries d JOIN rpe_schedules s USING(tenant_id,schedule_id)
			WHERE s.id=$1 AND d.status='available'`, schedule.ID).Scan(&execution); err != nil {
			t.Fatal(err)
		}
		var scheduled previewResponse
		request(t, http.MethodGet, "/api/rpe/download/"+execution, viewer, "", 200, &scheduled)
		check(t, scheduled)
		request(t, http.MethodPatch, reportPath, admin, `{"layout":{"sections":["vulnerabilities"],"period_days":30}}`, 200, nil)
		request(t, http.MethodPost, generate, admin, `{"format":"json"}`, 200, &generation)
		var updated previewResponse
		request(t, http.MethodGet, generation.URL, viewer, "", 200, &updated)
		if len(updated.Sections) != 1 || updated.Sections[0].Key != "vulnerabilities" || updated.Summary != "" {
			t.Fatalf("new runs did not adopt the saved edit: %+v", updated)
		}
		request(t, http.MethodDelete, reportPath, admin, "", 200, nil)
		request(t, http.MethodDelete, reportPath, admin, "", 404, nil)
		request(t, http.MethodGet, "/api/rpe/download/"+execution, viewer, "", 200, nil)
		request(t, http.MethodPatch, fmt.Sprintf("/api/rpe/schedules/%d", schedule.ID), admin, `{"status":"active"}`, 400, nil)
		var status string
		if err := owner.QueryRow(`SELECT status FROM rpe_schedules WHERE id=$1`, schedule.ID).Scan(&status); err != nil || status != "paused" {
			t.Fatalf("deleted report left the schedule active: %s, %v", status, err)
		}
	})

	t.Run("Executive PDF schedules share delivery with tenant scoping and recovery hold", func(t *testing.T) {
		app.SetMaxOpenConns(4)
		t.Cleanup(func() { app.SetMaxOpenConns(1) })
		t.Setenv("SMTP_HOST", "")
		address, messages, smtpMode := startReportSMTPFixture(t)
		_, port, _ := net.SplitHostPort(address)
		if _, err := owner.Exec(`INSERT INTO tenant_smtp_configs(tenant_id,host,port,from_addr,tls)
			VALUES (1,'127.0.0.1',$1,'fixture@example.test',false)
			ON CONFLICT (tenant_id) DO UPDATE SET host=excluded.host,port=excluded.port,from_addr=excluded.from_addr,tls=false`, port); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = owner.Exec(`DELETE FROM tenant_smtp_configs WHERE tenant_id=1`) })
		t.Cleanup(func() {
			_, _ = owner.Exec(`DELETE FROM cases WHERE title IN
				('Executive within SLA','Executive after SLA','Other tenant SLA')`)
		})
		if _, err := owner.Exec(`INSERT INTO cases (tenant_id,title,status,created_at,closed_at,sla_breach_at)
			VALUES (1,'Executive within SLA','closed',now()-interval '6 hours',now()-interval '4 hours',now()-interval '3 hours'),
			(1,'Executive after SLA','closed',now()-interval '6 hours',now()-interval '2 hours',now()-interval '3 hours'),
			(2,'Other tenant SLA','closed',now()-interval '6 hours',now()-interval '5 hours',now()-interval '3 hours')`); err != nil {
			t.Fatal(err)
		}
		const optionsPath = "/api/rpe/schedule-options"
		checkOptions := func(who, smtpStatus string, workerEnabled, canManage bool) {
			t.Helper()
			var options struct {
				SMTPStatus    string `json:"smtp_status"`
				WorkerEnabled bool   `json:"worker_enabled"`
				CanManage     bool   `json:"can_manage"`
			}
			res := request(t, http.MethodGet, optionsPath, who, "", 200, &options)
			if options.SMTPStatus != smtpStatus || options.WorkerEnabled != workerEnabled || options.CanManage != canManage ||
				res.Header().Get("Cache-Control") != "private, no-store" || strings.Contains(res.Body.String(), "127.0.0.1") {
				t.Fatalf("unexpected report options: %+v", options)
			}
		}
		t.Setenv("RPE_REPORT_DELIVERY_ENABLED", "true")
		checkOptions(admin, "configured", true, true)
		checkOptions(viewer, "configured", true, false)
		checkOptions(otherAdmin, "not_configured", true, true)
		t.Run("server fallback is reported without contacting SMTP", func(t *testing.T) {
			t.Setenv("SMTP_HOST", "relay-fixture.example.test")
			t.Setenv("RPE_REPORT_DELIVERY_ENABLED", "false")
			checkOptions(otherAdmin, "configured", false, true)
		})
		t.Run("configuration read failure is distinct from a missing relay", func(t *testing.T) {
			if _, err := owner.Exec(`REVOKE SELECT ON tenant_smtp_configs FROM xcloak_app`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`GRANT SELECT ON tenant_smtp_configs TO xcloak_app`); err != nil {
					t.Error(err)
				}
			})
			checkOptions(admin, "unavailable", true, true)
		})
		const path = "/api/scheduled-reports"
		const payload = `{"name":"Weekly Executive PDF","schedule":"17 8 * * 1","recipients":["alpha@example.test","beta@example.test","alpha@example.test"],"enabled":true}`
		request(t, http.MethodPost, path, viewer, payload, 403, nil)
		request(t, http.MethodPost, path, admin, strings.Replace(payload, "17 8", "60 8", 1), 400, nil)
		request(t, http.MethodPost, path, admin, strings.Replace(payload, "alpha@example.test", "alpha", 1), 400, nil)
		request(t, http.MethodPost, path, admin, strings.Replace(payload, `"name":`, `"report_type":"compliance","name":`, 1), 400, nil)

		var created models.ScheduledReport
		request(t, http.MethodPost, path, admin, payload, 201, &created)
		if created.ID == 0 || created.NextRunAt == nil || created.NextRunAt.UTC().Minute() != 17 || created.NextRunAt.UTC().Hour() != 8 ||
			created.NextRunAt.UTC().Weekday() != time.Monday || len(created.Recipients) != 2 {
			t.Fatalf("incorrect UTC schedule or recipients: %+v", created)
		}
		scheduleURL := fmt.Sprintf("%s/%d", path, created.ID)
		statusURL := scheduleURL + "/status"
		request(t, http.MethodPut, scheduleURL, otherAdmin, payload, 404, nil)
		request(t, http.MethodPatch, statusURL, otherAdmin, `{"enabled":true}`, 404, nil)
		request(t, http.MethodDelete, scheduleURL, otherAdmin, "", 404, nil)
		request(t, http.MethodPatch, statusURL, viewer, `{"enabled":false}`, 403, nil)
		request(t, http.MethodPatch, statusURL, admin, `{"enabled":false}`, 200, nil)
		request(t, http.MethodPatch, statusURL, admin, `{"enabled":true}`, 200, nil)
		request(t, http.MethodPut, scheduleURL, admin, strings.Replace(payload, "Weekly Executive PDF", "Executive pilot PDF", 1), 200, nil)
		var rowID int
		if err := owner.QueryRow(`SELECT id FROM rpe_schedules WHERE tenant_id='1' AND executive_schedule_id=$1`, created.ID).Scan(&rowID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodDelete, fmt.Sprintf("/api/rpe/schedules/%d", rowID), admin, "", 404, nil)
		var otherRows []models.ScheduledReport
		request(t, http.MethodGet, path, otherAdmin, "", 200, &otherRows)
		if len(otherRows) != 0 {
			t.Fatalf("cross-tenant schedule list: %+v", otherRows)
		}

		list := func(who string) models.ScheduledReport {
			t.Helper()
			var rows []models.ScheduledReport
			request(t, http.MethodGet, path, who, "", 200, &rows)
			for _, row := range rows {
				if row.ID == created.ID {
					return row
				}
			}
			t.Fatal("Executive schedule not listed")
			return models.ScheduledReport{}
		}
		if row := list(viewer); len(row.Recipients) != 0 {
			t.Fatal("viewer received recipient addresses")
		}
		var metrics models.ExecutiveMetrics
		request(t, http.MethodGet, "/api/executive/metrics", admin, "", 200, &metrics)
		if metrics.ResolutionSamples != 2 || metrics.SLASamples != 2 || metrics.SLAComplianceRate != 50 || metrics.MTTRHours != 3 {
			t.Fatalf("Executive case measurements incorrect: %+v", metrics)
		}
		manual := request(t, http.MethodGet, "/api/executive/report/download", viewer, "", 200, nil)
		if manual.Header().Get("Content-Type") != "application/pdf" || !bytes.HasPrefix(manual.Body.Bytes(), []byte("%PDF-")) {
			t.Fatal("manual download did not produce an Executive PDF")
		}

		makeDue := func() {
			t.Helper()
			if _, err := owner.Exec(`UPDATE rpe_schedules SET next_run_at=(now() AT TIME ZONE 'UTC')-interval '1 minute'
				WHERE tenant_id='1' AND executive_schedule_id=$1`, created.ID); err != nil {
				t.Fatal(err)
			}
		}
		makeDue()
		t.Setenv("RPE_REPORT_DELIVERY_ENABLED", "false")
		services.StartRPEReportRunner()
		services.RunDueRPESchedules()
		if row := list(admin); services.RPEReportDeliveryEnabled() || row.DeliveryStatus != nil ||
			row.NextRunAt == nil || row.NextRunAt.After(time.Now()) {
			t.Fatal("recovery hold did not prevent a due Executive delivery")
		}
		heldDownload := request(t, http.MethodGet, "/api/executive/report/download", viewer, "", 200, nil)
		if !bytes.HasPrefix(heldDownload.Body.Bytes(), []byte("%PDF-")) {
			t.Fatal("the recovery hold prevented a manual Executive PDF download")
		}
		overdue := *list(admin).NextRunAt
		skipURL := scheduleURL + "/skip-overdue"
		skipPayload := fmt.Sprintf(`{"run_at":%q}`, overdue.Format(time.RFC3339Nano))
		request(t, http.MethodPost, fmt.Sprintf("/api/rpe/schedules/%d/skip-overdue", rowID), admin, skipPayload, 404, nil)
		request(t, http.MethodPost, skipURL, viewer, skipPayload, 403, nil)
		request(t, http.MethodPost, skipURL, otherAdmin, skipPayload, 404, nil)
		request(t, http.MethodPost, skipURL, admin, `{}`, 400, nil)
		request(t, http.MethodPost, skipURL, admin, skipPayload, 200, nil)
		request(t, http.MethodPost, skipURL, admin, skipPayload, 409, nil)
		skipped := list(admin)
		if !skipped.Enabled || skipped.NextRunAt == nil || !skipped.NextRunAt.After(time.Now()) ||
			skipped.NextRunAt.UTC().Hour() != 8 || skipped.NextRunAt.UTC().Minute() != 17 ||
			skipped.NextRunAt.UTC().Weekday() != time.Monday || skipped.DeliveryStatus != nil {
			t.Fatalf("overdue skip did not advance the intact schedule to the next Monday: %+v", skipped)
		}
		var skips int
		if err := owner.QueryRow(`SELECT count(*) FROM rpe_audit
			WHERE tenant_id='1' AND action='schedule_overdue_skipped' AND object_name='Executive pilot PDF'
			  AND actor='fixture-admin' AND details LIKE $1`, "Skipped "+overdue.UTC().Format(time.RFC3339)+".%").Scan(&skips); err != nil || skips != 1 {
			t.Fatalf("expected one recorded skip, got %d: %v", skips, err)
		}
		t.Run("report audit history preserves exact evidence and pages by time", func(t *testing.T) {
			const auditPath = "/api/rpe/audit"
			type auditRow struct {
				ID        int        `json:"id"`
				Action    string     `json:"action"`
				Actor     string     `json:"actor"`
				Details   string     `json:"details"`
				ObjectID  string     `json:"object_id"`
				CreatedAt *time.Time `json:"created_at"`
			}
			var entries []auditRow
			request(t, http.MethodGet, auditPath+"?q="+url.QueryEscape("Executive pilot PDF fixture-admin Skipped"), viewer, "", 200, &entries)
			if len(entries) != 1 || entries[0].Action != "schedule_overdue_skipped" || entries[0].Actor != "fixture-admin" ||
				entries[0].CreatedAt == nil || !strings.Contains(entries[0].Details, overdue.UTC().Format(time.RFC3339)) {
				t.Fatalf("missing skip audit evidence: %+v", entries)
			}
			if _, err := owner.Exec(`INSERT INTO rpe_audit (tenant_id,action,object_type,object_id,actor,details,created_at)
				VALUES ('1','fixture','schedule','audit-fixture-old','fixture','AUDIT%fixture','2026-01-01 09:00:00'),
				('1','fixture','schedule','audit-fixture-new','fixture','AUDIT%fixture','2026-01-01 09:00:00'),
				('1','fixture','schedule','audit-fixture-undated','fixture','AUDIT%fixture',NULL),
				('2','fixture','schedule','audit-fixture-foreign','fixture','AUDIT%fixture','2026-01-02 09:00:00'),
				('1','fixture','schedule','audit-fixture-unrelated','fixture','AUDITXfixture','2026-01-03 09:00:00')`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`DELETE FROM rpe_audit WHERE object_id LIKE 'audit-fixture-%'`); err != nil {
					t.Error(err)
				}
			})
			search := auditPath + "?limit=1&q=" + url.QueryEscape("audit%fixture")
			for _, want := range []string{"audit-fixture-new", "audit-fixture-old", "audit-fixture-undated"} {
				res := request(t, http.MethodGet, search, viewer, "", 200, &entries)
				if len(entries) != 1 || entries[0].ObjectID != want ||
					res.Header().Get("Cache-Control") != "private, no-store" {
					t.Fatalf("audit page did not retain ordering and scope for %s: %+v", want, entries)
				}
				next := res.Header().Get("X-Next-Audit-ID")
				if (want == "audit-fixture-undated") != (next == "") || (next != "" && next != fmt.Sprint(entries[0].ID)) {
					t.Fatalf("unexpected audit cursor %q after %s", next, want)
				}
				search = auditPath + "?limit=1&q=" + url.QueryEscape("audit%fixture") + "&before_id=" + next
			}
			request(t, http.MethodGet, auditPath+"?before_id=bad", viewer, "", 400, nil)
			if _, err := owner.Exec(`REVOKE SELECT ON rpe_audit FROM xcloak_app`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`GRANT SELECT ON rpe_audit TO xcloak_app`); err != nil {
					t.Error(err)
				}
			})
			request(t, http.MethodGet, auditPath, viewer, "", 500, nil)
		})
		t.Setenv("RPE_REPORT_DELIVERY_ENABLED", "true")
		services.RunDueRPESchedules()
		select {
		case <-messages:
			t.Fatal("lifting the hold sent a skipped Executive run")
		default:
		}
		makeDue()
		var wg sync.WaitGroup
		for range 2 {
			wg.Add(1)
			go func() { defer wg.Done(); services.RunDueRPESchedules() }()
		}
		wg.Wait()
		services.RunDueRPESchedules()
		var capture smtpReportMessage
		select {
		case capture = <-messages:
		case <-time.After(2 * time.Second):
			t.Fatal("SMTP fixture did not receive Executive report")
		}
		if !slices.Equal(capture.recipients, []string{"<alpha@example.test>", "<beta@example.test>"}) {
			t.Fatalf("unexpected Executive recipient envelope: %v", capture.recipients)
		}
		email, err := mail.ReadMessage(bytes.NewReader(capture.data))
		if err != nil {
			t.Fatal(err)
		}
		_, params, err := mime.ParseMediaType(email.Header.Get("Content-Type"))
		if err != nil || !strings.Contains(email.Header.Get("Subject"), "Executive pilot PDF") || email.Header.Get("To") != "undisclosed-recipients:;" {
			t.Fatalf("unexpected Executive mail headers: %v, %v", email.Header, err)
		}
		parts := multipart.NewReader(email.Body, params["boundary"])
		if _, err := parts.NextPart(); err != nil {
			t.Fatal(err)
		}
		attachment, err := parts.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		pdf, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, attachment))
		if err != nil || !bytes.HasPrefix(pdf, []byte("%PDF-")) {
			t.Fatalf("invalid attached PDF: %v", err)
		}
		row := list(admin)
		if row.DeliveryStatus == nil || *row.DeliveryStatus != "smtp_accepted" || row.ExecutionID == nil || row.LastSentAt == nil ||
			row.NextRunAt == nil || row.NextRunAt.UTC().Minute() != 17 || row.DeliveryStartedAt == nil ||
			row.DeliveryFinishedAt == nil || row.DeliveryFinishedAt.Before(*row.DeliveryStartedAt) ||
			row.SMTPMessageID == nil || *row.SMTPMessageID != email.Header.Get("Message-ID") ||
			*row.SMTPMessageID != fmt.Sprintf("<%s@xcloak.tech>", *row.ExecutionID) {
			t.Fatalf("unexpected Executive delivery result: %+v", row)
		}
		exportURL := "/api/rpe/download/" + *row.ExecutionID
		export := request(t, http.MethodGet, exportURL, viewer, "", 200, nil)
		request(t, http.MethodGet, exportURL, otherAdmin, "", 404, nil)
		if !bytes.Equal(pdf, export.Body.Bytes()) || export.Header().Get("Content-Type") != "application/pdf" {
			t.Fatal("Executive download differs from the attached PDF")
		}
		select {
		case duplicate := <-messages:
			t.Fatalf("duplicate Executive report to %v", duplicate.recipients)
		default:
		}
		smtpMode.Store(2)
		nextDue := time.Now().UTC().Add(-30 * time.Second)
		if _, err := owner.Exec(`UPDATE rpe_schedules SET next_run_at=$1 WHERE tenant_id='1' AND executive_schedule_id=$2`, nextDue, created.ID); err != nil {
			t.Fatal(err)
		}
		services.RunDueRPESchedules()
		firstSent := row.LastSentAt
		firstMessageID := *row.SMTPMessageID
		row = list(admin)
		if row.DeliveryStatus == nil || *row.DeliveryStatus != "unconfirmed" || row.LastSentAt == nil || !row.LastSentAt.Equal(*firstSent) ||
			row.ExecutionID == nil || row.DeliveryError == nil || row.SMTPMessageID == nil || *row.SMTPMessageID == firstMessageID {
			t.Fatalf("unconfirmed delivery lost the accepted timestamp or PDF: %+v", row)
		}
		select {
		case unconfirmed := <-messages:
			message, err := mail.ReadMessage(bytes.NewReader(unconfirmed.data))
			if err != nil || message.Header.Get("Message-ID") != *row.SMTPMessageID {
				t.Fatalf("unconfirmed email did not match the recorded SMTP message ID: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("SMTP fixture did not capture the unconfirmed email")
		}
		request(t, http.MethodGet, "/api/rpe/download/"+*row.ExecutionID, viewer, "", 200, nil)
		if _, err := owner.Exec(`UPDATE rpe_schedules SET cron_expr='invalid' WHERE id=$1`, rowID); err != nil {
			t.Fatal(err)
		}
		makeDue()
		services.RunDueRPESchedules()
		request(t, http.MethodDelete, scheduleURL, admin, "", 200, nil)
		request(t, http.MethodDelete, scheduleURL, admin, "", 404, nil)
		request(t, http.MethodGet, exportURL, viewer, "", 200, nil)
		const historyPath = "/api/rpe/delivery-history"
		type historyPage struct {
			Attempts []struct {
				ID         string `json:"id"`
				ReportName string `json:"report_name"`
				Status     string `json:"status"`
				Error      string `json:"error_message"`
				ExportID   string `json:"export_execution_id"`
				MessageID  string `json:"smtp_message_id"`
			}
			Next string `json:"next_before_id"`
		}
		request(t, http.MethodGet, historyPath+"?before_id=invalid", viewer, "", 400, nil)
		var firstPage historyPage
		history := request(t, http.MethodGet, historyPath+"?limit=1", viewer, "", 200, &firstPage)
		if history.Header().Get("Cache-Control") != "private, no-store" || len(firstPage.Attempts) != 1 ||
			firstPage.Next == "" || firstPage.Next != firstPage.Attempts[0].ID ||
			firstPage.Attempts[0].Status != "failed" || firstPage.Attempts[0].Error == "" ||
			firstPage.Attempts[0].ReportName != "Executive pilot PDF" || firstPage.Attempts[0].ExportID != "" {
			t.Fatalf("history lost the attempt without an export after schedule deletion: %+v", firstPage)
		}
		type deliveryNotice struct {
			EventType  string `json:"event_type"`
			ReportName string `json:"report_name"`
			Message    string `json:"message"`
			Read       bool   `json:"read"`
			AttemptID  string `json:"delivery_attempt_id"`
		}
		var notices []deliveryNotice
		request(t, http.MethodGet, "/api/rpe/notifications", viewer, "", 200, &notices)
		if !slices.ContainsFunc(notices, func(notice deliveryNotice) bool {
			return notice.EventType == "report_failed" && notice.ReportName == "Executive pilot PDF" &&
				notice.Message == firstPage.Attempts[0].Error && notice.AttemptID == firstPage.Attempts[0].ID && !notice.Read
		}) {
			t.Fatal("the recorded Executive claim failure was missing from unread notifications")
		}
		var secondPage historyPage
		request(t, http.MethodGet, historyPath+"?limit=1&before_id="+firstPage.Next, viewer, "", 200, &secondPage)
		if len(secondPage.Attempts) != 1 || secondPage.Attempts[0].Status != "unconfirmed" ||
			secondPage.Attempts[0].MessageID != *row.SMTPMessageID || secondPage.Attempts[0].ExportID != *row.ExecutionID {
			t.Fatalf("history lost the older SMTP evidence or download: %+v", secondPage)
		}
		var focused historyPage
		detailURL := historyPath + "?attempt_id=" + secondPage.Attempts[0].ID
		request(t, http.MethodGet, detailURL, viewer, "", 200, &focused)
		if len(focused.Attempts) != 1 || focused.Attempts[0] != secondPage.Attempts[0] || focused.Next != "" {
			t.Fatalf("the selected delivery did not match the historical attempt: %+v", focused)
		}
		request(t, http.MethodGet, detailURL, otherAdmin, "", 404, nil)
		request(t, http.MethodGet, detailURL+"&before_id="+firstPage.Next, viewer, "", 400, nil)
		var otherHistory historyPage
		request(t, http.MethodGet, historyPath+"?before_id="+firstPage.Next, otherAdmin, "", 200, &otherHistory)
		if otherHistory.Attempts == nil || len(otherHistory.Attempts) != 0 || otherHistory.Next != "" {
			t.Fatalf("delivery history exposed another tenant's runs: %+v", otherHistory)
		}

		if _, err := owner.Exec(`DELETE FROM rpe_exports WHERE tenant_id='1' AND execution_id=$1`, *row.ExecutionID); err != nil {
			t.Fatal(err)
		}
		const executionsPath = "/api/rpe/executions"
		type executionRow struct {
			ID          string     `json:"execution_id"`
			StartedAt   *time.Time `json:"started_at"`
			DownloadURL *string    `json:"download_url"`
		}
		var exports []executionRow
		exportHistoryResponse := request(t, http.MethodGet, executionsPath, viewer, "", 200, &exports)
		if exportHistoryResponse.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal("execution history was cacheable")
		}
		var foundDownload, foundRemoved bool
		for _, execution := range exports {
			switch execution.ID {
			case strings.TrimPrefix(exportURL, "/api/rpe/download/"):
				foundDownload = execution.DownloadURL != nil && *execution.DownloadURL == exportURL && execution.StartedAt != nil
			case *row.ExecutionID:
				foundRemoved = execution.DownloadURL == nil
			}
		}
		if !foundDownload || !foundRemoved {
			t.Fatalf("execution history did not distinguish a saved export from a removed file: %+v", exports)
		}
		request(t, http.MethodGet, executionsPath, otherAdmin, "", 200, &exports)
		if exports == nil || len(exports) != 0 {
			t.Fatal("execution history returned another tenant's exports")
		}
		t.Run("execution history errors are not empty results", func(t *testing.T) {
			if _, err := owner.Exec(`REVOKE SELECT ON rpe_executions FROM xcloak_app`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`GRANT SELECT ON rpe_executions TO xcloak_app`); err != nil {
					t.Error(err)
				}
			})
			request(t, http.MethodGet, executionsPath, viewer, "", 500, nil)
		})
	})

	t.Run("report analytics measure completed runs and retained payloads", func(t *testing.T) {
		var tenant int
		if err := owner.QueryRow(`INSERT INTO tenants (name,slug) VALUES ('Report analytics fixture','report-analytics-fixture')
			RETURNING id`).Scan(&tenant); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`DELETE FROM tenants WHERE id=$1`, tenant); err != nil {
				t.Error(err)
			}
		})
		reader := token(tenant, "viewer", "report-analytics-reader", false)
		const path = "/api/rpe/analytics"
		type reportCount struct {
			ID    string `json:"report_id"`
			Name  string `json:"report_name"`
			Count int    `json:"count"`
		}
		type formatCount struct {
			Format string
			Count  int
		}
		type analytics struct {
			Total     int           `json:"total_executions"`
			Completed int           `json:"success_executions"`
			Failed    int           `json:"failed_executions"`
			Other     int           `json:"other_executions"`
			Rate      *string       `json:"success_rate"`
			Average   *float64      `json:"avg_duration_ms"`
			Exports   int           `json:"retained_exports"`
			Bytes     int           `json:"storage_bytes"`
			Reports   []reportCount `json:"most_generated"`
			Formats   []formatCount `json:"by_export_format"`
		}
		var empty analytics
		request(t, http.MethodGet, path, reader, "", 200, &empty)
		if empty.Total != 0 || empty.Rate != nil || empty.Average != nil || empty.Reports == nil || empty.Formats == nil {
			t.Fatalf("empty analytics reported measurements: %+v", empty)
		}
		if _, err := owner.Exec(`INSERT INTO rpe_executions (tenant_id,execution_id,report_id,report_name,status,duration_ms)
			VALUES ($1,'AN-01','A','Old title','completed',0),($1,'AN-02','A','Same title','completed',2000),
			       ($1,'AN-03','B','Same title','completed',4000),($1,'AN-04','B','Failure label','failed',9000),
			       ($1,'AN-05','C','Running report','running',5000),
			       ('2','AN-foreign','A','Other tenant','completed',999999)`, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(`INSERT INTO rpe_exports (tenant_id,export_id,report_id,report_name,format,file_size_bytes,content,binary_content,exported_by)
			VALUES ($1,'AE-01','A','Binary export','pdf',99999,'ignored',decode('414243','hex'),'fixture'),
			       ($1,'AE-02','A','Legacy export','txt',99999,'éé',NULL,'fixture'),
			       ($1,'AE-03','A','Expired export','xlsx',99999,NULL,NULL,'fixture'),
			       ($1,'AE-04','B','Text fallback','txt',99999,'x',decode('','hex'),'fixture'),
			       ('2','AE-foreign','A','Other tenant export','csv',99999,'private',NULL,'fixture')`, tenant); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, query := range []string{
				`DELETE FROM rpe_executions WHERE tenant_id=$1 OR execution_id='AN-foreign'`,
				`DELETE FROM rpe_exports WHERE tenant_id=$1 OR export_id='AE-foreign'`,
			} {
				if _, err := owner.Exec(query, tenant); err != nil {
					t.Error(err)
				}
			}
		})
		var data analytics
		response := request(t, http.MethodGet, path, reader, "", 200, &data)
		if response.Header().Get("Cache-Control") != "private, no-store" || data.Total != 5 || data.Completed != 3 ||
			data.Failed != 1 || data.Other != 1 || data.Rate == nil || *data.Rate != "75.0" ||
			data.Average == nil || *data.Average != 2000 || data.Exports != 3 || data.Bytes != 8 {
			t.Fatalf("unexpected report measurements: %+v", data)
		}
		if !slices.Equal(data.Reports, []reportCount{{"A", "Same title", 2}, {"B", "Same title", 1}}) ||
			!slices.Equal(data.Formats, []formatCount{{"txt", 2}, {"pdf", 1}}) {
			t.Fatalf("unexpected retained formats or generated-report groups: %+v", data)
		}
		if _, err := owner.Exec(`REVOKE SELECT ON rpe_exports FROM xcloak_app`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`GRANT SELECT ON rpe_exports TO xcloak_app`); err != nil {
				t.Error(err)
			}
		})
		request(t, http.MethodGet, path, reader, "", 500, nil)
	})

	t.Run("report dashboard scopes outcomes storage and export permissions", func(t *testing.T) {
		var tenant int
		if err := owner.QueryRow(`INSERT INTO tenants (name,slug) VALUES ('Report dashboard fixture','report-dashboard-fixture') RETURNING id`).Scan(&tenant); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, table := range []string{"rpe_schedules", "rpe_reports", "rpe_executions", "rpe_exports"} {
				if _, err := owner.Exec("DELETE FROM "+table+" WHERE tenant_id=$1", tenant); err != nil {
					t.Error(err)
				}
			}
			if _, err := owner.Exec(`DELETE FROM tenants WHERE id=$1`, tenant); err != nil {
				t.Error(err)
			}
		})
		const path = "/api/rpe/dashboard"
		reader := token(tenant, "viewer", "report-dashboard-reader", false)
		manager := token(tenant, "admin", "report-dashboard-manager", false)
		type dashboard struct {
			Reports   int  `json:"total_reports"`
			Schedules int  `json:"scheduled_reports"`
			Completed int  `json:"generated_today"`
			Failed    int  `json:"failed_reports"`
			Exports   int  `json:"export_history"`
			Bytes     int  `json:"storage_bytes"`
			Audit     bool `json:"can_export_audit"`
			Recent    []struct {
				Name  string     `json:"report_name"`
				Start *time.Time `json:"started_at"`
			} `json:"recent_executions"`
			Categories []struct {
				Category string
				Count    int
			} `json:"by_category"`
			Upcoming []struct {
				At time.Time `json:"next_run_at"`
			} `json:"upcoming_schedules"`
		}
		var empty dashboard
		request(t, http.MethodGet, path, reader, "", 200, &empty)
		if empty.Reports != 0 || empty.Schedules != 0 || empty.Bytes != 0 || empty.Recent == nil || len(empty.Recent) != 0 ||
			empty.Categories == nil || len(empty.Categories) != 0 || empty.Upcoming == nil || len(empty.Upcoming) != 0 || empty.Audit {
			t.Fatalf("unexpected empty dashboard: %+v", empty)
		}
		for _, query := range []string{
			`INSERT INTO rpe_reports (tenant_id,report_id,name,status) VALUES ($1,'DASH-A','Active report','active'),($1,'DASH-I','Archived report','inactive')`,
			`INSERT INTO rpe_schedules (tenant_id,schedule_id,report_id,report_name,next_run_at,status) VALUES
			  ($1,'DASH-S','DASH-A','Active report','2030-01-02 03:04:05','active'),($1,'DASH-P','DASH-A','Paused report',now(),'paused')`,
			`INSERT INTO rpe_executions (tenant_id,execution_id,report_id,report_name,status,started_at,completed_at)
			  VALUES ($1,'DASH-NEW','DASH-A','Recently completed','completed',(now() AT TIME ZONE 'UTC')-interval '25 hours',now() AT TIME ZONE 'UTC'),
			         ($1,'DASH-OLD','DASH-A','Old failure','failed',(now() AT TIME ZONE 'UTC')-interval '26 hours',(now() AT TIME ZONE 'UTC')-interval '25 hours'),
			         ($1,'DASH-LEGACY','DASH-A','Legacy failure','failed',now() AT TIME ZONE 'UTC',NULL),
			         ($1,'DASH-NOSTART','DASH-A','No start time','running',NULL,NULL)`,
			`INSERT INTO rpe_exports (tenant_id,export_id,report_id,report_name,format,file_size_bytes,content,binary_content,exported_by)
			  VALUES ($1,'DASH-PDF','DASH-A','Saved PDF','pdf',10000,'ignored',decode('414243','hex'),'fixture'),
			         ($1,'DASH-TXT','DASH-A','Saved text','txt',10000,'é',NULL,'fixture'),
			         ($1,'DASH-NIL','DASH-A','Missing payload','txt',10000,NULL,NULL,'fixture')`,
		} {
			if _, err := owner.Exec(query, tenant); err != nil {
				t.Fatal(err)
			}
		}
		var data dashboard
		response := request(t, http.MethodGet, path, manager, "", 200, &data)
		if response.Header().Get("Cache-Control") != "private, no-store" ||
			data.Reports != 1 || data.Schedules != 1 || data.Completed != 1 || data.Failed != 1 || data.Bytes != 5 || data.Exports != 2 || !data.Audit {
			t.Fatalf("unexpected populated dashboard: %+v", data)
		}
		if len(data.Recent) != 4 || data.Recent[0].Name != "Legacy failure" || data.Recent[3].Start != nil ||
			len(data.Categories) != 1 || data.Categories[0].Category != "security" || data.Categories[0].Count != 1 ||
			len(data.Upcoming) != 1 || data.Upcoming[0].At.UTC().Format(time.RFC3339) != "2030-01-02T03:04:05Z" {
			t.Fatalf("unexpected dashboard lists: %+v", data)
		}
		const exportFixtureID = 1900000
		for _, query := range []string{
			`INSERT INTO agents (tenant_id,id,machine_id,hostname,os) VALUES ($1,$2,'dashboard-export-agent','Report endpoint','Linux')`,
			`INSERT INTO alerts (tenant_id,agent_id,severity,rule_name,log_message,suppressed_until)
			  VALUES ($1,$2,'medium','Open fixture',' =1+1',NULL),($1,$2,'medium','Snoozed fixture','Hidden',now()+interval '1 hour')`,
			`INSERT INTO incidents (tenant_id,id,agent_id,title,severity,description)
			  VALUES ($1,$2,$2,'Incident fixture','low','Description, with a comma')`,
			`INSERT INTO vulnerabilities (tenant_id,agent_id,package_name,package_version,cve_id,severity,cvss_score,description,remediation)
			  VALUES ($1,$2,'fixture-pkg','1.2.3','CVE-FIXTURE','high',8.4,'Example finding','Upgrade the package')`,
			`INSERT INTO audit_logs (tenant_id,id,action,details,username)
			  VALUES ($1,$2,'QUICK_EXPORT_FIXTURE','This tenant only','audit-fixture')`,
		} {
			if _, err := owner.Exec(query, tenant, exportFixtureID); err != nil {
				t.Fatal(err)
			}
		}
		request(t, http.MethodGet, "/api/export/audit", reader, "", 403, nil)
		var audit struct {
			Count int
			Logs  []struct{ Action string }
		}
		response = request(t, http.MethodGet, "/api/export/audit", manager, "", 200, &audit)
		if response.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(response.Header().Get("Content-Disposition"), ".json") ||
			audit.Count != 1 || len(audit.Logs) != 1 || audit.Logs[0].Action != "QUICK_EXPORT_FIXTURE" {
			t.Fatalf("unexpected audit export: %v %+v", response.Header(), audit)
		}
		for _, fixture := range []struct {
			kind   string
			values []string
		}{
			{"alerts", []string{"Open fixture", "' =1+1"}},
			{"incidents", []string{"Incident fixture", "Description, with a comma"}},
			{"vulnerabilities", []string{"fixture-pkg", "1.2.3", "CVE-FIXTURE", "8.4", "Upgrade the package"}},
		} {
			response = request(t, http.MethodGet, "/api/export/"+fixture.kind, reader, "", 200, nil)
			rows, err := csv.NewReader(response.Body).ReadAll()
			if err != nil || len(rows) != 2 || response.Header().Get("Content-Type") != "text/csv" ||
				!strings.Contains(response.Header().Get("Content-Disposition"), ".csv") {
				t.Fatalf("unexpected %s export: %v %v %v", fixture.kind, response.Header(), rows, err)
			}
			for _, value := range fixture.values {
				if !slices.Contains(rows[1], value) {
					t.Errorf("%s export is missing %q: %v", fixture.kind, value, rows[1])
				}
			}
		}

		if _, err := owner.Exec(`REVOKE SELECT ON rpe_exports FROM xcloak_app`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`GRANT SELECT ON rpe_exports TO xcloak_app`); err != nil {
				t.Error(err)
			}
		})
		request(t, http.MethodGet, path, reader, "", 500, nil)
	})

	t.Run("report notification receipts are private to each operator", func(t *testing.T) {
		const path = "/api/rpe/notifications"
		create := func(tenant int, read bool) int {
			t.Helper()
			var id int
			if err := owner.QueryRow(`INSERT INTO rpe_notifications (tenant_id,event_type,title,message,read)
				VALUES ($1,'report_generated','Receipt fixture','Report ready',$2) RETURNING id`, tenant, read).Scan(&id); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`DELETE FROM rpe_notifications WHERE id=$1`, id); err != nil {
					t.Error(err)
				}
			})
			return id
		}
		readState := func(who string) map[int]bool {
			t.Helper()
			var data []struct {
				ID   int
				Read bool
			}
			res := request(t, http.MethodGet, path, who, "", 200, &data)
			if res.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatal("notification state was cacheable")
			}
			state := make(map[int]bool, len(data))
			for _, item := range data {
				state[item.ID] = item.Read
			}
			return state
		}
		shown, legacy, other := create(1, false), create(1, true), create(2, false)
		first := readState(viewer)
		if first[shown] || !first[legacy] {
			t.Fatalf("unexpected initial or legacy read state: %+v", first)
		}
		if _, visible := first[other]; visible {
			t.Fatal("viewer received another tenant's notification")
		}
		newArrival := create(1, false)
		mark := fmt.Sprintf(`{"ids":[%d,%d]}`, shown, other)
		request(t, http.MethodPatch, path+"/read", viewer, mark, 200, nil)
		request(t, http.MethodPatch, path+"/read", viewer, mark, 200, nil)
		if state := readState(viewer); !state[shown] || state[newArrival] || !state[legacy] {
			t.Fatalf("selective acknowledgement marked the wrong rows: %+v", state)
		}
		if readState(admin)[shown] || readState(otherAdmin)[other] {
			t.Fatal("one operator's acknowledgement affected another account")
		}
		var visible int
		if err := app.QueryRow(`SELECT count(*) FROM rpe_notification_receipts`).Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("unscoped application role read %d receipts: %v", visible, err)
		}
		t.Run("write failures are returned", func(t *testing.T) {
			if _, err := owner.Exec(`REVOKE INSERT ON rpe_notification_receipts FROM xcloak_app`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`GRANT INSERT ON rpe_notification_receipts TO xcloak_app`); err != nil {
					t.Error(err)
				}
			})
			request(t, http.MethodPatch, path+"/read", admin, fmt.Sprintf(`{"ids":[%d]}`, shown), 500, nil)
		})
		request(t, http.MethodPatch, path+"/read", admin, `{}`, 200, nil)
		if state := readState(admin); !state[shown] || !state[newArrival] {
			t.Fatalf("legacy mark-all request did not acknowledge the caller's notifications: %+v", state)
		}
		if readState(viewer)[newArrival] {
			t.Fatal("legacy mark-all request affected a different operator")
		}
	})

	t.Run("email settings and recipients respect tenant row security", func(t *testing.T) {
		const settings = "/api/settings/smtp"
		const rules = "/api/notifications/email"
		request(t, http.MethodPut, settings, viewer, `{"host":"relay.example.test"}`, 403, nil)
		request(t, http.MethodPut, settings, admin, `{"tenant_id":2,"host":"relay-one.example.test","port":"587","username":"first","password":"smtp-fixture-secret","from_addr":"first@example.test","tls":true}`, 200, nil)
		request(t, http.MethodPut, settings, otherAdmin, `{"host":"relay-two.example.test","port":"587","username":"second","password":"different-fixture-secret","from_addr":"second@example.test","tls":true}`, 200, nil)
		request(t, http.MethodPut, settings, admin, `{"host":"relay-one.example.test","port":"465","username":"first","from_addr":"first@example.test","tls":true}`, 200, nil)
		var config models.TenantSMTPConfig
		response := request(t, http.MethodGet, settings, admin, "", 200, &config)
		if config.Host != "relay-one.example.test" || config.Port != "465" || config.Password != "" ||
			strings.Contains(response.Body.String(), "smtp-fixture-secret") || response.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("unexpected SMTP configuration response: %+v", config)
		}
		if cfg := services.LoadSMTPConfigForTenant(1); cfg == nil || cfg.Password != "smtp-fixture-secret" || cfg.Host != "relay-one.example.test" {
			t.Fatal("tenant relay resolver lost the override or saved password")
		}
		t.Setenv("SMTP_HOST", "default-relay.example.test")
		if cfg := services.LoadSMTPConfigForTenant(987654); cfg != nil {
			t.Fatal("unknown tenant fell back to the global relay")
		}

		var one, two struct {
			ID int `json:"id"`
		}
		request(t, http.MethodPost, rules, analyst, `{"name":"forbidden","recipient":"admin@example.test"}`, 403, nil)
		request(t, http.MethodPost, rules, admin, `{"name":"invalid","recipient":"broken address"}`, 400, nil)
		request(t, http.MethodPost, rules, admin, `{"name":"tenant one","severity":"high","recipient":"first@example.test"}`, 200, &one)
		request(t, http.MethodPost, rules, otherAdmin, `{"name":"tenant two","severity":"any","recipient":"second@example.test"}`, 200, &two)
		if one.ID == 0 || two.ID == 0 || one.ID == two.ID {
			t.Fatal("rules did not persist independently")
		}
		if got := services.GetEmailRecipients("HIGH", 1, 1); !slices.Equal(got, []string{"first@example.test"}) {
			t.Fatalf("wrong tenant alert recipients: %v", got)
		}
		if got := services.GetEmailRecipients("high", 1, 3); len(got) != 0 {
			t.Fatalf("foreign agent received recipients: %v", got)
		}
		if got := services.GetEmailRecipients("critical", 2, 3); !slices.Equal(got, []string{"second@example.test"}) {
			t.Fatalf("tenant any-severity rule was not selected: %v", got)
		}
		firstRule := fmt.Sprintf("%s/%d", rules, one.ID)
		request(t, http.MethodPatch, firstRule+"/toggle", otherAdmin, `{"enabled":false}`, 404, nil)
		request(t, http.MethodPatch, firstRule+"/toggle", admin, `{}`, 400, nil)
		request(t, http.MethodPatch, firstRule+"/toggle", admin, `{"enabled":false}`, 200, nil)
		if got := services.GetEmailRecipients("high", 1, 1); len(got) != 0 {
			t.Fatalf("disabled rule remained active: %v", got)
		}
		request(t, http.MethodDelete, firstRule, otherAdmin, "", 404, nil)

		for _, table := range []string{"tenant_smtp_configs", "email_alert_rules"} {
			var unscoped int
			if err := app.QueryRow(`SELECT count(*) FROM ` + table).Scan(&unscoped); err != nil || unscoped != 0 {
				t.Fatalf("%s permitted an unscoped read: %d %v", table, unscoped, err)
			}
			err := database.WithTenantTx(context.Background(), 1, func(tx *sql.Tx) error {
				var own, foreign int
				err := tx.QueryRow(`SELECT count(*) FILTER (WHERE tenant_id=1),count(*) FILTER (WHERE tenant_id<>1) FROM `+table).Scan(&own, &foreign)
				if err != nil {
					return err
				}
				if own != 1 || foreign != 0 {
					return fmt.Errorf("own=%d foreign=%d", own, foreign)
				}
				res, err := tx.Exec(`DELETE FROM ` + table + ` WHERE tenant_id=2`)
				if err != nil {
					return err
				}
				n, err := res.RowsAffected()
				if err != nil {
					return err
				}
				if n != 0 {
					return fmt.Errorf("unscoped delete affected %d rows", n)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("%s isolation failed: %v", table, err)
			}
		}
		for _, statement := range []string{
			`INSERT INTO tenant_smtp_configs (tenant_id,host) VALUES (2,'fixture.invalid') ON CONFLICT (tenant_id) DO UPDATE SET host=EXCLUDED.host`,
			`INSERT INTO email_alert_rules (tenant_id,name,recipient) VALUES (2,'foreign rule','foreign@example.test')`,
		} {
			err := database.WithTenantTx(context.Background(), 1, func(tx *sql.Tx) error {
				_, err := tx.Exec(statement)
				return err
			})
			var pg *pq.Error
			if !errors.As(err, &pg) || pg.Code != "42501" {
				t.Fatalf("foreign write did not encounter a row-security policy: %v", err)
			}
		}
		request(t, http.MethodDelete, firstRule, admin, "", 200, nil)
		t.Cleanup(func() {
			_, _ = owner.Exec(`DELETE FROM email_alert_rules WHERE recipient IN ('first@example.test','second@example.test'); DELETE FROM tenant_smtp_configs WHERE host IN ('relay-one.example.test','relay-two.example.test')`)
		})
	})

	t.Run("API key lifecycle stays scoped to its tenant and role", func(t *testing.T) {
		const keysPath = "/api/api-keys"
		const profile = "/api/auth/profile"
		const valid = `{"label":"  Event exporter  ","role":"viewer","expires_in_days":90}`
		keyPath := func(id int) string { return fmt.Sprintf("%s/%d", keysPath, id) }
		type issuedKey struct {
			Secret string        `json:"key"`
			Record models.APIKey `json:"api_key"`
		}
		issue := func(actor, payload string) issuedKey {
			t.Helper()
			var result issuedKey
			response := request(t, http.MethodPost, keysPath, actor, payload, http.StatusOK, &result)
			if response.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(result.Secret, "xck_") ||
				result.Record.ID == 0 || !strings.HasPrefix(result.Secret, result.Record.KeyPrefix) {
				t.Fatal("creation did not return an uncached credential and masked record")
			}
			return result
		}

		request(t, http.MethodPost, keysPath, viewer, valid, http.StatusForbidden, nil)
		request(t, http.MethodPost, keysPath, admin, `{"label":"   ","role":"viewer"}`, http.StatusBadRequest, nil)
		request(t, http.MethodPost, keysPath, admin, `{"label":"Invalid expiry","role":"viewer","expires_in_days":-1}`, http.StatusBadRequest, nil)
		request(t, http.MethodPost, keysPath, admin, `{"label":"Invalid expiry","role":"viewer","expires_in_days":36501}`, http.StatusBadRequest, nil)

		current := issue(admin, valid)
		if current.Record.Label != "Event exporter" || current.Record.ExpiresAt == nil ||
			time.Until(*current.Record.ExpiresAt) < 89*24*time.Hour {
			t.Fatal("stored label or expiration does not match the request")
		}
		var hash string
		if err := owner.QueryRow(`SELECT key_hash FROM api_keys WHERE id=$1`, current.Record.ID).Scan(&hash); err != nil ||
			hash != repositories.HashToken(current.Secret) {
			t.Fatalf("API key digest not stored correctly: %v", err)
		}

		var identity struct {
			TenantID int    `json:"tenant_id"`
			Role     string `json:"role"`
		}
		request(t, http.MethodGet, profile, current.Secret, "", http.StatusOK, &identity)
		if identity.TenantID != 1 || identity.Role != "viewer" {
			t.Fatal("credential identity does not match its key record")
		}
		request(t, http.MethodGet, keysPath, current.Secret, "", http.StatusForbidden, nil)
		request(t, http.MethodDelete, keyPath(current.Record.ID), otherAdmin, "", http.StatusNotFound, nil)

		var rows []models.APIKey
		list := request(t, http.MethodGet, keysPath, admin, "", http.StatusOK, &rows)
		if strings.Contains(list.Body.String(), current.Secret) || strings.Contains(list.Body.String(), hash) {
			t.Fatal("key list leaked credential material")
		}
		if !slices.ContainsFunc(rows, func(key models.APIKey) bool {
			return key.ID == current.Record.ID && key.LastUsedAt != nil
		}) {
			t.Fatal("key list did not show the last authorized use")
		}
		var otherRows []models.APIKey
		request(t, http.MethodGet, keysPath, otherAdmin, "", http.StatusOK, &otherRows)
		if slices.ContainsFunc(otherRows, func(key models.APIKey) bool { return key.ID == current.Record.ID }) {
			t.Fatal("another organization's key list included this key")
		}

		if _, err := owner.Exec(`UPDATE api_keys SET expires_at=NOW() - INTERVAL '1 second' WHERE id=$1`, current.Record.ID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, profile, current.Secret, "", http.StatusUnauthorized, nil)

		const custom = `{"name":"event-exporter","permissions":["manage_api_keys"]}`
		var customRole models.CustomRole
		request(t, http.MethodPost, "/api/custom-roles", admin, custom, http.StatusOK, &customRole)
		const roleKey = `{"label":"Role-bound reader","role":"event-exporter"}`
		request(t, http.MethodPost, keysPath, otherAdmin, roleKey, http.StatusBadRequest, nil)
		bound := issue(admin, roleKey)
		request(t, http.MethodGet, profile, bound.Secret, "", http.StatusOK, nil)
		request(t, http.MethodGet, keysPath, bound.Secret, "", http.StatusOK, nil)
		request(t, http.MethodPost, keysPath, bound.Secret, valid, http.StatusForbidden, nil)
		rolePath := fmt.Sprintf("/api/custom-roles/%d", customRole.ID)
		request(t, http.MethodPut, rolePath, admin, `{"permissions":[]}`, http.StatusOK, nil)
		request(t, http.MethodGet, keysPath, bound.Secret, "", http.StatusForbidden, nil)
		request(t, http.MethodDelete, rolePath, admin, "", http.StatusOK, nil)
		request(t, http.MethodGet, profile, bound.Secret, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, "/api/custom-roles", admin, custom, http.StatusOK, nil)
		request(t, http.MethodGet, profile, bound.Secret, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, keysPath, admin, "", http.StatusOK, &rows)
		if !slices.ContainsFunc(rows, func(key models.APIKey) bool { return key.ID == bound.Record.ID && key.RoleUnavailable }) {
			t.Fatal("a removed custom role should be visible in the key inventory")
		}

		otherService := issue(otherAdmin, `{"label":"Admin integration","role":"admin"}`)
		otherViewer := issue(otherAdmin, valid)
		request(t, http.MethodPost, keysPath, otherService.Secret, valid, http.StatusForbidden, nil)
		request(t, http.MethodGet, profile, otherViewer.Secret, "", http.StatusOK, nil)
		request(t, http.MethodDelete, keyPath(otherViewer.Record.ID), otherService.Secret, "", http.StatusOK, nil)
		request(t, http.MethodGet, profile, otherViewer.Secret, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, keysPath, otherAdmin, "", http.StatusOK, &otherRows)
		if !slices.ContainsFunc(otherRows, func(key models.APIKey) bool {
			return key.ID == otherViewer.Record.ID && key.RevokedAt != nil
		}) {
			t.Fatal("list did not show the revoked key")
		}
		var auditTenant int
		if err := owner.QueryRow(`SELECT tenant_id FROM audit_logs WHERE action='REVOKE_API_KEY' AND details=$1 AND username='api-key:Admin integration'`,
			fmt.Sprintf("key id %d", otherViewer.Record.ID)).Scan(&auditTenant); err != nil || auditTenant != 2 {
			t.Fatalf("revocation audit tenant=%d, err=%v", auditTenant, err)
		}
		var pausedTenant int
		if err := owner.QueryRow(`INSERT INTO tenants (name, slug, is_active)
			VALUES ('API key pause fixture', 'key-pause-fixture', true) RETURNING id`).Scan(&pausedTenant); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`DELETE FROM tenants WHERE id=$1`, pausedTenant); err != nil {
				t.Error(err)
			}
		})
		pausedAdmin := token(pausedTenant, "admin", "paused-key-fixture-admin", false)
		pausedKey := issue(pausedAdmin, valid)
		request(t, http.MethodGet, profile, pausedKey.Secret, "", http.StatusOK, nil)
		if _, err := owner.Exec(`UPDATE tenants SET is_active=false WHERE id=$1`, pausedTenant); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, profile, pausedKey.Secret, "", http.StatusUnauthorized, nil)
	})

	t.Run("configuration and write permissions", func(t *testing.T) {
		request(t, http.MethodPost, "/api/firewall/rules", "", "{}", 401, nil)
		request(t, http.MethodPost, "/api/firewall/rules", analyst, "{}", 403, nil)
		request(t, http.MethodPut, "/api/firewall/rules/1", analyst, "{}", 403, nil)
		request(t, http.MethodPut, "/api/firewall/rules/1", admin, `{"name":"fixture","action":"unknown"}`, 400, nil)
		request(t, http.MethodPost, "/api/tasks", viewer, "{}", 403, nil)
		request(t, http.MethodPost, "/api/alerts/1/respond", analyst, "{}", 403, nil)
		request(t, http.MethodPost, "/api/alerts/1/acknowledge", viewer, "{}", 403, nil)
		request(t, http.MethodDelete, "/api/alerts/1/snooze", viewer, "", 403, nil)
		request(t, http.MethodPost, "/api/ai/triage/1", viewer, "", 403, nil)
		request(t, http.MethodPost, "/api/alerts/1/execute-recommendation", viewer, "{}", 403, nil)
		request(t, http.MethodPost, "/api/cases/1/alerts", viewer, `{"alert_id":1}`, 403, nil)
		request(t, http.MethodPut, "/api/incidents/1/status", viewer, `{"status":"resolved"}`, 403, nil)
		request(t, http.MethodPost, "/api/incidents/1/tasks", viewer, `{"text":"Inspect fixture"}`, 403, nil)
	})

	t.Run("alert counts, search, state and audit", func(t *testing.T) {
		var page struct {
			Alerts  []models.Alert `json:"alerts"`
			Total   int            `json:"total"`
			PerPage int            `json:"per_page"`
			Page    int            `json:"page"`
		}
		request(t, http.MethodGet, "/api/alerts/paginated?per_page=0", viewer, "", 200, &page)
		if page.Total != 3 || page.PerPage != 50 || len(page.Alerts) != 3 {
			t.Fatalf("invalid default pagination: total=%d per_page=%d rows=%d", page.Total, page.PerPage, len(page.Alerts))
		}
		request(t, http.MethodGet, "/api/alerts/paginated?per_page=1&q=failed", analyst, "", 200, &page)
		if page.Total != 1 || len(page.Alerts) != 1 || page.Alerts[0].ID != 3 {
			t.Fatal("search did not apply before pagination")
		}
		request(t, http.MethodGet, "/api/alerts/paginated?q=%25", analyst, "", 200, &page)
		if page.Total != 0 {
			t.Fatal("a literal percent matched unrelated records")
		}
		request(t, http.MethodGet, "/api/alerts/paginated?from=2026-01-03&to=2026-01-02", viewer, "", 400, nil)
		request(t, http.MethodGet, "/api/alerts/paginated?from=2026-02-29", viewer, "", 400, nil)
		request(t, http.MethodGet, "/api/alerts/paginated?from=2999-01-01", viewer, "", 200, &page)
		if page.Total != 0 {
			t.Fatal("future date range returned historical alerts")
		}
		request(t, http.MethodGet, "/api/alerts/paginated?page=900&per_page=2", viewer, "", 200, &page)
		if page.Page != 2 || page.Total != 3 || len(page.Alerts) != 1 {
			t.Fatalf("invalid last page: %+v", page)
		}

		var result map[string]int
		request(t, http.MethodPost, "/api/alerts/bulk-acknowledge", analyst, `{"ids":[1,1,4,9999]}`, 200, &result)
		if result["acknowledged"] != 1 {
			t.Fatalf("incorrect bulk count: %v", result)
		}
		request(t, http.MethodPatch, "/api/alerts/1/note", analyst, `{"note":"reviewed"}`, 200, nil)
		request(t, http.MethodPatch, "/api/alerts/2/snooze", analyst, `{"minutes":10}`, 200, nil)
		request(t, http.MethodGet, "/api/alerts/paginated?status=open", analyst, "", 200, &page)
		if page.Total != 1 || page.Alerts[0].ID != 3 {
			t.Fatal("open tab did not exclude the acknowledged and snoozed alerts")
		}
		request(t, http.MethodGet, "/api/alerts/paginated?status=snoozed", analyst, "", 200, &page)
		if page.Total != 1 || page.Alerts[0].ID != 2 || page.Alerts[0].SuppressedUntil == nil {
			t.Fatal("snoozed tab did not return the suppressed alert")
		}
		request(t, http.MethodDelete, "/api/alerts/2/snooze", otherAdmin, "", 404, nil)
		request(t, http.MethodDelete, "/api/alerts/2/snooze", analyst, "", 200, nil)
		request(t, http.MethodGet, "/api/alerts/paginated?status=snoozed", analyst, "", 200, &page)
		if page.Total != 0 {
			t.Fatal("resumed alert still appears in the snoozed tab")
		}

		request(t, http.MethodPost, "/api/alerts/bulk-resolve", admin, `{"ids":[1,4,9999]}`, 200, &result)
		if result["resolved"] != 1 {
			t.Fatalf("incorrect bulk resolution count: %v", result)
		}
		request(t, http.MethodPost, "/api/alerts/1/acknowledge", analyst, "{}", 409, nil)
		request(t, http.MethodPost, "/api/alerts/4/resolve", analyst, "{}", 404, nil)
		var detail struct {
			Alert models.Alert `json:"alert"`
		}
		request(t, http.MethodGet, "/api/alerts/1", analyst, "", 200, &detail)
		a := detail.Alert
		if a.Status != "resolved" || a.Hostname != "web-01" || a.AcknowledgedBy != "fixture-analyst" || a.ResolvedBy != "fixture-admin" ||
			a.AcknowledgedAt == nil || a.ResolvedAt == nil || a.ResolvedAt.Before(*a.AcknowledgedAt) || a.Note != "reviewed" {
			t.Fatalf("incorrect saved alert history: %+v", a)
		}
		var audited int
		if err := owner.QueryRow(`SELECT count(*) FROM audit_logs WHERE tenant_id = 1
			AND (action, username) IN (('ALERT_ACK', 'fixture-analyst'), ('ALERT_RESOLVE', 'fixture-admin'))`).Scan(&audited); err != nil || audited != 2 {
			t.Fatalf("saved audit rows = %d, err = %v", audited, err)
		}
		t.Setenv("LLM_PROVIDER", "anthropic")
		t.Setenv("ANTHROPIC_API_KEY", "")
		request(t, http.MethodPost, "/api/ai/triage/4", admin, "", 404, nil)
		request(t, http.MethodPost, "/api/ai/triage/1", admin, "", 502, nil)
		request(t, http.MethodGet, "/api/alerts/1", analyst, "", 200, &detail)
		if detail.Alert.AITriagedAt != nil {
			t.Fatal("failed AI triage changed the alert history")
		}
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/api/generate" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"response":"{\"summary\":\"Review the recorded fixture.\",\"recommended_action\":\"Manual review\"}","done":true}`)
		}))
		defer provider.Close()
		t.Setenv("LLM_PROVIDER", "ollama")
		t.Setenv("OLLAMA_URL", provider.URL)
		request(t, http.MethodPost, "/api/ai/triage/1", admin, "", 200, nil)
		request(t, http.MethodGet, "/api/alerts/1", viewer, "", 200, &detail)
		if detail.Alert.AITriagedAt == nil || detail.Alert.AISummary != "Review the recorded fixture." {
			t.Fatal("provider response was not persisted under the application role")
		}
	})

	t.Run("enrolled endpoint scope and approvals", func(t *testing.T) {
		_, err := owner.Exec(`INSERT INTO log_sources (tenant_id, name, agent_id) VALUES (1, 'External source fixture', 2);
			UPDATE agents SET status='online', last_seen=NOW()-INTERVAL '10 minutes' WHERE id=1;`)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Exec(`DELETE FROM log_sources WHERE tenant_id=1 AND name='External source fixture'`)
		var inventory []models.Agent
		response := request(t, http.MethodGet, "/api/agents?scope=endpoints", viewer, "", 200, &inventory)
		if len(inventory) != 1 || inventory[0].ID != 1 || inventory[0].HeartbeatState != "offline" ||
			strings.Contains(response.Body.String(), "tok-aaa") || strings.Contains(response.Body.String(), "token_digest") {
			t.Fatalf("incorrect endpoint-only inventory: %+v", inventory)
		}
		request(t, http.MethodPost, "/api/agents/bulk", admin, `{"agent_ids":[1,2],"action":"collect_processes"}`, 404, nil)
		request(t, http.MethodPost, "/api/agents/bulk", admin, `{"agent_ids":[1],"action":"unknown_fixture_task"}`, 400, nil)
		var state struct {
			Status string `json:"status"`
		}
		request(t, http.MethodPost, "/api/agents/bulk", admin, `{"agent_ids":[1],"action":"isolate_host"}`, 200, &state)
		if state.Status != "pending_approval" {
			t.Fatalf("disruptive request was not held: %s", state.Status)
		}
		request(t, http.MethodGet, "/api/tasks/pending-approval", viewer, "", 403, nil)
		var pending []struct {
			AgentID  int    `json:"agent_id"`
			TaskType string `json:"task_type"`
		}
		request(t, http.MethodGet, "/api/tasks/pending-approval", admin, "", 200, &pending)
		if len(pending) != 1 || pending[0].AgentID != 1 || pending[0].TaskType != "isolate_host" {
			t.Fatalf("incorrect approval listing: %+v", pending)
		}
		request(t, http.MethodGet, "/api/tasks/pending-approval", otherAdmin, "", 200, &pending)
		if len(pending) != 0 {
			t.Fatal("approval list included another tenant's request")
		}
	})

	t.Run("case links reflect real relationships", func(t *testing.T) {
		var response map[string]bool
		request(t, http.MethodPost, "/api/cases/1/alerts", analyst, `{"alert_id":1}`, 200, &response)
		if !response["changed"] {
			t.Fatal("first link did not report a change")
		}
		request(t, http.MethodPost, "/api/cases/1/alerts", analyst, `{"alert_id":1}`, 200, &response)
		if response["changed"] {
			t.Fatal("repeated link reported a change")
		}
		request(t, http.MethodPost, "/api/cases/1/alerts", otherAdmin, `{"alert_id":4}`, 404, nil)
		request(t, http.MethodPost, "/api/cases/1/alerts", analyst, `{"alert_id":4}`, 404, nil)
		var linked []models.Alert
		request(t, http.MethodGet, "/api/cases/1/alerts", viewer, "", 200, &linked)
		if len(linked) != 1 || linked[0].ID != 1 || linked[0].Status != "resolved" {
			t.Fatalf("case read returned the wrong alert: %+v", linked)
		}
		request(t, http.MethodGet, "/api/cases/1/alerts", otherAdmin, "", 404, nil)
		request(t, http.MethodDelete, "/api/cases/1/alerts/1", otherAdmin, "", 404, nil)
		request(t, http.MethodDelete, "/api/cases/1/alerts/1", analyst, "", 200, &response)
		if !response["changed"] {
			t.Fatal("unlink did not report a change")
		}
		var remaining, events int
		if err := owner.QueryRow(`SELECT (SELECT count(*) FROM case_alerts), (
			SELECT count(*) FROM case_timeline WHERE case_id = 1 AND tenant_id = 1 AND event_type IN ('alert_linked', 'alert_unlinked')
		)`).Scan(&remaining, &events); err != nil || remaining != 0 || events != 2 {
			t.Fatalf("links = %d, timeline rows = %d, err = %v", remaining, events, err)
		}
	})

	t.Run("case workspace task and note persistence", func(t *testing.T) {
		request(t, http.MethodPatch, "/api/cases/2", analyst, `{"title":"Denied"}`, 404, nil)
		request(t, http.MethodDelete, "/api/cases/2", analyst, "", 404, nil)
		request(t, http.MethodPost, "/api/cases/2/tasks", analyst, `{"title":"Denied"}`, 404, nil)
		request(t, http.MethodPost, "/api/cases/2/notes", analyst, `{"content":"Denied"}`, 404, nil)
		var created struct {
			ID int `json:"id"`
		}
		request(t, http.MethodPost, "/api/cases/1/tasks", analyst, `{"title":"Review logs"}`, 200, &created)
		taskPath := fmt.Sprintf("/api/cases/1/tasks/%d", created.ID)
		request(t, http.MethodPatch, taskPath, analyst, `{"status":"unknown"}`, 400, nil)
		request(t, http.MethodPatch, fmt.Sprintf("/api/cases/3/tasks/%d", created.ID), analyst, `{"status":"done"}`, 404, nil)
		request(t, http.MethodPatch, taskPath, analyst, `{"status":"done"}`, 200, nil)
		var tasks []struct {
			Title  string `json:"title"`
			Status string `json:"status"`
		}
		request(t, http.MethodGet, "/api/cases/1/tasks", viewer, "", 200, &tasks)
		if len(tasks) != 1 || tasks[0].Title != "Review logs" || tasks[0].Status != "done" {
			t.Fatalf("task status did not persist: %+v", tasks)
		}
		request(t, http.MethodPost, "/api/cases/1/notes", analyst, `{"content":"Logs reviewed","author":"someone else"}`, 200, nil)
		var notes []struct {
			Content string `json:"content"`
			Author  string `json:"author"`
		}
		request(t, http.MethodGet, "/api/cases/1/notes", viewer, "", 200, &notes)
		if len(notes) != 1 || notes[0].Content != "Logs reviewed" || notes[0].Author != "fixture-analyst" {
			t.Fatalf("incorrect saved note: %+v", notes)
		}
		for _, table := range []string{"case_tasks", "case_notes", "case_timeline"} {
			var unscoped int
			if err := app.QueryRow(`SELECT count(*) FROM ` + table).Scan(&unscoped); err != nil || unscoped != 0 {
				t.Fatalf("%s read escaped tenant scope: %d %v", table, unscoped, err)
			}
			err := database.WithTenantTx(context.Background(), 1, func(tx *sql.Tx) error {
				_, err := tx.Exec(`INSERT INTO ` + table + ` (case_id,tenant_id) VALUES (2,2)`)
				return err
			})
			var pg *pq.Error
			if !errors.As(err, &pg) || pg.Code != "42501" {
				t.Fatalf("%s cross-tenant insert did not encounter the policy: %v", table, err)
			}
		}
	})

	t.Run("agent inventory upload and collection receipts", func(t *testing.T) {
		// The app pool is running as xcloak_app. Exercise a non-default tenant
		// to catch both missing RLS context and incorrect tenant defaults.
		uploads := []struct {
			upload, read, payload, marker string
		}{
			{"/api/agents/processes", "/processes", `[{"pid":17,"process_name":"qa-inventory-process","cpu_percent":"0","mem_percent":"0"}]`, "qa-inventory-process"},
			{"/api/agents/connections", "/connections", `[{"protocol":"tcp","local_address":"192.0.2.14:1234","remote_address":"192.0.2.15:443","state":"ESTABLISHED","pid":17}]`, "192.0.2.15:443"},
			{"/api/agents/users", "/users", `[{"username":"qa-inventory-user","uid":501,"shell":"/bin/sh"}]`, "qa-inventory-user"},
			{"/api/agents/packages", "/packages", `[{"package_name":"qa-inventory-package","version":"1.2.3"}]`, "qa-inventory-package"},
			{"/api/agents/services", "/services", `[{"service_name":"qa-inventory-service","service_state":"running"}]`, "qa-inventory-service"},
		}
		for _, fixture := range uploads {
			request(t, http.MethodPost, fixture.upload, "tok-ccc", fixture.payload, http.StatusOK, nil)
			var rows []map[string]any
			request(t, http.MethodGet, "/api/agents/3"+fixture.read, otherAdmin, "", http.StatusOK, &rows)
			if len(rows) != 1 || !strings.Contains(fmt.Sprint(rows[0]), fixture.marker) {
				t.Fatalf("%s did not return the uploaded snapshot: %+v", fixture.read, rows)
			}
		}
		hash := strings.Repeat("a", 64)
		request(t, http.MethodPost, "/api/filehashes", "tok-ccc",
			fmt.Sprintf(`[{"file_path":"/qa/fixture.txt","file_name":"fixture.txt","sha256_hash":%q,"file_size":1}]`, hash), http.StatusOK, nil)
		var hashes []models.FileHash
		request(t, http.MethodGet, "/api/agents/3/filehashes", otherAdmin, "", http.StatusOK, &hashes)
		if len(hashes) != 1 || hashes[0].SHA256Hash != hash {
			t.Fatalf("wrong saved file hashes: %+v", hashes)
		}
		request(t, http.MethodPost, "/api/agents/fim", "tok-ccc",
			fmt.Sprintf(`{"files":[{"file_path":"/qa/fixture.txt","sha256_hash":%q,"file_size":1}],"watch_paths":["/qa"]}`, hash), http.StatusOK, nil)
		var baseline []models.FIMBaseline
		request(t, http.MethodGet, "/api/agents/3/fim/baseline", otherAdmin, "", http.StatusOK, &baseline)
		if len(baseline) != 1 || baseline[0].SHA256 != hash {
			t.Fatalf("wrong saved file baseline: %+v", baseline)
		}
		request(t, http.MethodPost, "/api/agents/fim", "tok-ccc",
			`{"files":[],"watch_paths":["/qa"],"complete_paths":[],"skip_deletion":true}`, http.StatusOK, nil)
		var violations []models.FIMAlert
		request(t, http.MethodGet, "/api/agents/3/fim/alerts", otherAdmin, "", http.StatusOK, &violations)
		if len(violations) != 0 {
			t.Fatalf("partial scan generated a deletion alert: %+v", violations)
		}

		request(t, http.MethodPost, "/api/agents/registry", "tok-ccc",
			`[{"hive":"HKLM","key_path":"SOFTWARE\\QaInventory","name":"QASetting","type":"REG_SZ","data":"qa-registry-value"}]`, http.StatusOK, nil)
		var settings []models.RegistryEntry
		request(t, http.MethodGet, "/api/agents/3/registry", otherAdmin, "", http.StatusOK, &settings)
		if len(settings) != 1 || settings[0].Data != "qa-registry-value" {
			t.Fatalf("registry read did not return the saved record: %+v", settings)
		}
		var summary models.AgentSummary
		request(t, http.MethodGet, "/api/agents/3/summary", otherAdmin, "", http.StatusOK, &summary)
		if summary.Processes != 1 || summary.Connections != 1 || summary.Services != 1 || summary.Packages != 1 || summary.Users != 1 {
			t.Fatalf("summary does not match uploaded inventory: %+v", summary)
		}
		request(t, http.MethodGet, "/api/agents/3/summary", admin, "", http.StatusNotFound, nil)

		var receipt struct {
			ID     int    `json:"id"`
			Status string `json:"status"`
		}
		request(t, http.MethodPost, "/api/tasks", viewer, `{"agent_id":1,"task_type":"collect_processes","payload":{}}`, http.StatusForbidden, nil)
		request(t, http.MethodPost, "/api/tasks", otherAdmin, `{"agent_id":3,"task_type":"collect_services","payload":{}}`, http.StatusOK, &receipt)
		if receipt.ID < 1 || receipt.Status != "pending" {
			t.Fatalf("invalid inventory task receipt: %+v", receipt)
		}
		var claim struct {
			Tasks []models.AgentTask `json:"tasks"`
		}
		request(t, http.MethodGet, "/api/tasks/agent/3", "tok-ccc", "", http.StatusOK, &claim)
		if len(claim.Tasks) != 1 || claim.Tasks[0].ID != receipt.ID || claim.Tasks[0].Status != "running" {
			t.Fatalf("unexpected claimed inventory tasks: %+v", claim.Tasks)
		}
		request(t, http.MethodGet, "/api/tasks/agent/3", "tok-ccc", "", http.StatusOK, &claim)
		if len(claim.Tasks) != 0 {
			t.Fatalf("inventory task was claimed again: %+v", claim.Tasks)
		}
		request(t, http.MethodPost, "/api/tasks/result", "tok-ccc", fmt.Sprintf(`{"task_id":%d,"status":"failed","result":"service telemetry unavailable"}`, receipt.ID), http.StatusOK, nil)
		var history []models.AgentTask
		request(t, http.MethodGet, "/api/agents/3/tasks", otherAdmin, "", http.StatusOK, &history)
		if len(history) != 1 || history[0].ID != receipt.ID || history[0].Status != "failed" ||
			history[0].RequestedBy == nil || *history[0].RequestedBy != "other-admin" {
			t.Fatalf("inventory outcome not persisted with operator: %+v", history)
		}
	})

	t.Run("desktop policy revisions and USB observations", func(t *testing.T) {
		const path = "/api/agents/2/policies"
		const agentPolicy = "/api/agents/self/desktop-policy"
		const observation = "/api/agents/self/desktop-observation"
		const history = "/api/agents/2/usb-history"
		const deny = `{"expected_revision":0,"removable_disk_write":"deny"}`
		var p struct {
			Revision    int64  `json:"revision"`
			Mode        string `json:"removable_disk_write"`
			Observation *struct {
				Revision  int64      `json:"revision"`
				State     string     `json:"state"`
				USBScanAt *time.Time `json:"usb_scan_at"`
			} `json:"observation"`
		}
		request(t, http.MethodGet, path, admin, "", http.StatusOK, &p)
		if p.Revision != 0 || p.Mode != "monitor" || p.Observation != nil {
			t.Fatalf("unexpected default policy: %+v", p)
		}
		request(t, http.MethodPut, path, viewer, deny, http.StatusForbidden, nil)
		request(t, http.MethodPut, path, otherAdmin, deny, http.StatusNotFound, nil)
		request(t, http.MethodPut, "/api/agents/1/policies", admin, deny, http.StatusUnprocessableEntity, nil)
		request(t, http.MethodPut, path, admin, deny, http.StatusOK, &p)
		if p.Revision != 1 || p.Mode != "deny" {
			t.Fatalf("assignment was not saved: %+v", p)
		}
		request(t, http.MethodPut, path, admin, deny, http.StatusConflict, nil)
		request(t, http.MethodGet, agentPolicy, "tok-bbb", "", http.StatusOK, &p)
		if p.Revision != 1 {
			t.Fatalf("endpoint did not receive assigned policy: %+v", p)
		}
		request(t, http.MethodPost, observation, "tok-bbb", `{"revision":0,"state":"monitoring"}`, http.StatusConflict, nil)
		request(t, http.MethodPost, observation, "tok-aaa", `{"revision":0,"state":"configured"}`, http.StatusUnprocessableEntity, nil)
		const attached = `{"revision":1,"state":"local_opt_in_required","usb_devices":[{"key":"ab0123456789abcdab0123456789abcd","name":"QA storage fixture"}]}`
		for _, body := range []string{
			attached, attached,
			`{"revision":1,"state":"local_opt_in_required"}`,
			`{"revision":1,"state":"local_opt_in_required","usb_devices":[]}`,
		} {
			request(t, http.MethodPost, observation, "tok-bbb", body, http.StatusNoContent, nil)
		}
		var events []struct {
			Event      string    `json:"event"`
			Name       string    `json:"device_name"`
			ObservedAt time.Time `json:"observed_at"`
		}
		request(t, http.MethodGet, history, admin, "", http.StatusOK, &events)
		if len(events) != 2 || events[0].Event != "disconnected" || events[1].Event != "connected" ||
			events[1].Name != "QA storage fixture" || events[1].ObservedAt.IsZero() {
			t.Fatalf("unexpected USB history: %+v", events)
		}
		request(t, http.MethodGet, history, otherAdmin, "", http.StatusNotFound, nil)
		request(t, http.MethodGet, path, viewer, "", http.StatusOK, &p)
		if p.Observation == nil || p.Observation.Revision != 1 || p.Observation.State != "local_opt_in_required" || p.Observation.USBScanAt == nil {
			t.Fatalf("incorrect observation: %+v", p.Observation)
		}
		request(t, http.MethodPut, path, admin,
			`{"expected_revision":1,"removable_disk_write":"monitor"}`, http.StatusOK, &p)
		if p.Revision != 2 || p.Mode != "monitor" {
			t.Fatalf("withdrawal was not saved: %+v", p)
		}
	})

	t.Run("live response cannot be requested or approved by the wrong identity", func(t *testing.T) {
		// Empty payload tests the review queue only. This fixture never runs on an endpoint.
		body := `{"agent_id":2,"task_type":"execute_script","payload":{}}`
		request(t, http.MethodPost, "/api/tasks", viewer, body, http.StatusForbidden, nil)
		var receipt struct {
			ID     int    `json:"id"`
			Status string `json:"status"`
		}
		request(t, http.MethodPost, "/api/tasks", admin, body, http.StatusOK, &receipt)
		if receipt.ID == 0 || receipt.Status != "pending_approval" {
			t.Fatalf("Live Response did not enter approval queue: %+v", receipt)
		}
		request(t, http.MethodPost, fmt.Sprintf("/api/tasks/%d/approve", receipt.ID), admin, "", http.StatusConflict, nil)
		var poll struct {
			Tasks []models.AgentTask `json:"tasks"`
		}
		request(t, http.MethodGet, "/api/tasks/agent/2", "tok-bbb", "", http.StatusOK, &poll)
		for _, task := range poll.Tasks {
			if task.ID == receipt.ID {
				t.Fatal("unapproved Live Response reached the endpoint")
			}
		}
		request(t, http.MethodPost, fmt.Sprintf("/api/tasks/%d/reject", receipt.ID), admin, "", http.StatusOK, nil)
	})

	t.Run("endpoint control assessment uses scoped fresh evidence and atomic scores", func(t *testing.T) {
		const agentID = 1
		const reportPath = "/api/cis/agents/1"
		const scanPath = reportPath + "/scan"
		const linux = "tok-aaa"
		const windows = "tok-bbb"

		read := func(path string) services.CISAssessment {
			t.Helper()
			var report services.CISAssessment
			r := request(t, http.MethodGet, path, viewer, "", 200, &report)
			if r.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatal("assessment response was cacheable")
			}
			return report
		}
		assert := func(report services.CISAssessment, id, expected string) {
			t.Helper()
			for _, f := range report.Findings {
				if f.ID == id {
					if f.Status != expected {
						t.Fatalf("%s = %s, want %s (%s)", id, f.Status, expected, f.Evidence)
					}
					return
				}
			}
			t.Fatalf("missing control %s", id)
		}
		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := owner.Exec(query, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec(`UPDATE agents SET platform_category='linux' WHERE id=1`)
		exec(`UPDATE agents SET platform_category='windows' WHERE id=2`)
		request(t, http.MethodGet, reportPath, otherAdmin, "", 404, nil)
		request(t, http.MethodPost, scanPath, otherAdmin, "", 404, nil)
		request(t, http.MethodPost, scanPath, viewer, "", 403, nil)

		if r := read(reportPath); r.ReviewState != "not_assessed" || r.Score != nil {
			t.Fatalf("unrun endpoint had a score: %+v", r)
		}
		// Older rows used incompatible evidence rules and must be reassessed.
		exec(`INSERT INTO cis_findings (tenant_id,agent_id,control_id,platform,category,title,status,severity,description)
			VALUES (1,1,'obsolete-fixture','linux','Fixture','Old inferred pass','pass','low','Old rule')`)
		r := read(reportPath)
		if r.ReviewState != "legacy" || r.Score != nil {
			t.Fatalf("legacy result appeared to be verified: %+v", r)
		}
		assert(r, "obsolete-fixture", "unknown")

		request(t, http.MethodPost, scanPath, admin, "", 200, nil)
		r = read(reportPath)
		if r.Total == 0 || r.Unknown != r.Total || r.Score != nil || r.CheckedAt == nil {
			t.Fatalf("missing evidence produced a compliance verdict: %+v", r)
		}

		request(t, http.MethodPost, "/api/agents/packages?snapshot=by_source", linux,
			`{"sources":[{"source":"dpkg","state":"collected","packages":[{"package_name":"cups","version":"1.0"}]},{"source":"rpm","state":"failed"},{"source":"pacman","state":"unavailable"}]}`, 200, nil)
		request(t, http.MethodPost, "/api/agents/services", linux,
			`[{"service_name":"auditd.service","service_state":"running"},{"service_name":"ufw.service","service_state":"exited"},{"service_name":"sshd@fixture.service","service_state":"running"}]`, 200, nil)
		request(t, http.MethodPost, "/api/agents/users", linux,
			`[{"username":"root","uid":0,"shell":"/bin/bash"},{"username":"fixture","uid":700,"shell":"/bin/bash"},{"username":"unknown","shell":"/bin/bash"}]`, 200, nil)
		request(t, http.MethodPost, "/api/agents/heartbeat", linux,
			`{"version":"fixture","security_posture":{"age_seconds":20,"linux_policy":{"regular_uid_min":500,"empty_passwords":false}}}`, 200, nil)
		request(t, http.MethodPost, scanPath, admin, "", 200, nil)
		r = read(reportPath)
		assert(r, "CIS-L-2.2.3", "fail")
		assert(r, "CIS-L-2.3.4", "unknown")
		assert(r, "CIS-L-4.1.1", "pass")
		assert(r, "CIS-L-3.4.1", "unknown")
		assert(r, "CIS-L-5.2.1", "pass")
		assert(r, "CIS-L-5.4.1", "pass")
		assert(r, "CIS-L-5.4.4", "unknown")
		if r.Score == nil || *r.Score != float64(r.Pass)*100/float64(r.Pass+r.Fail) ||
			r.Coverage == nil || *r.Coverage != float64(r.Assessed)*100/float64(r.Total) {
			t.Fatalf("pass rate and coverage did not reflect verified checks: %+v", r.CISCounts)
		}
		if slices.ContainsFunc(r.Findings, func(f services.CISFinding) bool { return f.ID == "obsolete-fixture" }) {
			t.Fatal("superseded control still contributed to the report")
		}
		var summary services.CISCounts
		request(t, http.MethodGet, reportPath+"/score", viewer, "", 200, &summary)
		if summary.Assessed != r.Assessed || summary.Total != r.Total || *summary.Score != *r.Score {
			t.Fatal("score and findings routes disagreed")
		}

		// Effective profile values must not be inferred from a configured registry value.
		request(t, http.MethodPost, "/api/agents/heartbeat", windows,
			`{"version":"fixture","security_posture":{"age_seconds":0,"windows_policy":{"minimum_password":14,"lockout_threshold":0,"firewall_domain":true,"firewall_private":false,"guest_disabled":true,"rdp_security_layer":2}}}`, 200, nil)
		request(t, http.MethodPost, "/api/cis/agents/2/scan", admin, "", 200, nil)
		w := read("/api/cis/agents/2")
		assert(w, "CIS-W-1.1.4", "pass")
		assert(w, "CIS-W-1.2.1", "fail")
		assert(w, "CIS-W-9.1.1", "pass")
		assert(w, "CIS-W-9.2.1", "fail")
		assert(w, "CIS-W-9.3.1", "unknown")
		assert(w, "CIS-W-2.3.1.2", "pass")
		assert(w, "CIS-W-18.9.65.2", "pass")

		// A rejected write retains the previous complete snapshot.
		exec(`ALTER TABLE cis_findings ADD CONSTRAINT test_cis_abort CHECK (agent_id <> 1) NOT VALID`)
		defer exec(`ALTER TABLE cis_findings DROP CONSTRAINT test_cis_abort`)
		request(t, http.MethodPost, scanPath, admin, "", 500, nil)
		after := read(reportPath)
		if after.CheckedAt == nil || !after.CheckedAt.Equal(*r.CheckedAt) || len(after.Findings) != len(r.Findings) || after.Pass != r.Pass {
			t.Fatalf("failed write replaced the last complete assessment: %+v", after)
		}

		var fleet struct {
			Score    *float64 `json:"fleet_score"`
			Assessed int      `json:"assessed"`
			Total    int      `json:"total"`
		}
		request(t, http.MethodGet, "/api/cis/summary", viewer, "", 200, &fleet)
		if fleet.Score == nil || fleet.Assessed != r.Assessed+w.Assessed || fleet.Total != r.Total+w.Total {
			t.Fatalf("fleet score did not use the same verification scope: %+v", fleet)
		}
		request(t, http.MethodGet, "/api/cis/summary", otherAdmin, "", 200, &fleet)
		if fleet.Score != nil || fleet.Total != 0 {
			t.Fatalf("cross-tenant endpoint results contributed to fleet totals: %+v", fleet)
		}
	})
	t.Run("security status separates observed posture from response requests", func(t *testing.T) {
		type enrollment struct {
			ID    int    `json:"agent_id"`
			Token string `json:"token"`
		}
		register := func(osName, key string) enrollment {
			t.Helper()
			if _, err := owner.Exec(`INSERT INTO agent_install_tokens (token,tenant_id) VALUES ($1,1)`, key); err != nil {
				t.Fatal(err)
			}
			var enrolled enrollment
			body := fmt.Sprintf(`{"install_token":%q,"machine_id":%q,"hostname":%q,"os":%q}`, key, key, key, osName)
			request(t, http.MethodPost, "/api/agents/register", "", body, 200, &enrolled)
			t.Cleanup(func() { owner.Exec(`DELETE FROM agents WHERE id=$1`, enrolled.ID) })
			return enrolled
		}
		statusPath := func(id int) string { return fmt.Sprintf("/api/agents/%d/security-status", id) }
		read := func(id int) api.AgentSecurityStatus {
			t.Helper()
			var result api.AgentSecurityStatus
			response := request(t, http.MethodGet, statusPath(id), viewer, "", 200, &result)
			if response.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatal("endpoint security evidence was cacheable")
			}
			return result
		}
		heartbeat := func(claim enrollment, body string) {
			t.Helper()
			request(t, http.MethodPost, "/api/agents/heartbeat", claim.Token, body, 200, nil)
		}
		check := func(status api.AgentSecurityStatus, key, state string, want *bool) {
			t.Helper()
			for _, row := range status.Checks {
				if row.Key == key {
					if row.State == state && (row.Value == nil && want == nil || row.Value != nil && want != nil && *row.Value == *want) {
						return
					}
					t.Fatalf("check %s = %+v, want %s and %v", key, row, state, want)
				}
			}
			t.Fatalf("missing security check %s in %+v", key, status)
		}
		yes, no := true, false
		linux := register("Debian GNU/Linux 12", "linux-security-fixture")
		windows := register("Windows 11", "windows-security-fixture")
		request(t, http.MethodGet, statusPath(linux.ID), otherAdmin, "", 404, nil)
		request(t, http.MethodGet, "/api/agents/-1/security-status", viewer, "", 400, nil)

		initial := read(linux.ID)
		if initial.PostureState != "unavailable" || initial.ObservedAt != nil || initial.IsolationRequest != nil {
			t.Fatalf("unmeasured endpoint appeared assessed: %+v", initial)
		}
		heartbeat(linux, `{"version":"fixture","security_posture":{"age_seconds":180,"secure_boot":false,"tpm_present":true,"system_disk_protected":true,"firewall_profiles":true}}`)
		current := read(linux.ID)
		if current.SensorHealth != "current" || current.PostureState != "current" ||
			current.ObservedAt == nil || time.Since(*current.ObservedAt) < 175*time.Second ||
			current.FirewallEnabled != nil || current.DefenderStatus != "unknown" || current.IsIsolated != nil {
			t.Fatalf("Linux evidence had the wrong source or age: %+v", current)
		}
		check(current, "secure_boot", "current", &no)
		check(current, "linux_tpm_visible", "current", &yes)
		check(current, "linux_root_dmcrypt", "current", &yes)

		heartbeat(linux, `{"version":"fixture","security_posture":{"age_seconds":900,"secure_boot":true}}`)
		stale := read(linux.ID)
		if stale.PostureState != "stale" || stale.SensorHealth != "current" || stale.SecureBoot != nil {
			t.Fatalf("recent heartbeat refreshed an old measurement: %+v", stale)
		}
		check(stale, "secure_boot", "stale", &yes)

		heartbeat(linux, `{"version":"legacy"}`)
		check(read(linux.ID), "secure_boot", "unavailable", nil)
		heartbeat(linux, `{"version":"fixture","security_posture":{"age_seconds":-1,"secure_boot":true}}`)
		check(read(linux.ID), "secure_boot", "unavailable", nil)
		heartbeat(linux, `{"version":"fixture","security_posture":{"age_seconds":0}}`)
		measuredNothing := read(linux.ID)
		if measuredNothing.PostureState != "unavailable" || measuredNothing.ObservedAt == nil {
			t.Fatalf("an empty probe report appeared to establish security settings: %+v", measuredNothing)
		}

		heartbeat(windows, `{"version":"fixture","security_posture":{"age_seconds":0,"firewall_profiles":false,"defender_antivirus":true,"defender_tamper":false,"system_disk_protected":true}}`)
		windowsStatus := read(windows.ID)
		check(windowsStatus, "windows_firewall_profiles", "current", &no)
		check(windowsStatus, "bitlocker_os", "current", &yes)
		check(windowsStatus, "defender_tamper", "current", &no)
		check(windowsStatus, "defender_realtime", "unavailable", nil)
		if windowsStatus.DefenderStatus != "enabled" || windowsStatus.TamperProtection != nil {
			t.Fatalf("Defender was reported as a generic endpoint protection: %+v", windowsStatus)
		}

		const isolationInsert = `INSERT INTO agent_tasks(agent_id,tenant_id,task_type,status,result,completed_at,created_at)
			VALUES ($1,1,$2,$3,$4,now(),clock_timestamp()) RETURNING id`
		var failedRequest, removalRequest int
		if err := owner.QueryRow(isolationInsert, linux.ID, "isolate_host", "completed", "isolate failed: permission denied").Scan(&failedRequest); err != nil {
			t.Fatal(err)
		}
		isolation := read(linux.ID).IsolationRequest
		if isolation == nil || isolation.ID != failedRequest || isolation.Status != "failed" || isolation.CompletedAt == nil {
			t.Fatalf("legacy failed command appeared successful: %+v", isolation)
		}
		var fleet []models.Agent
		request(t, http.MethodGet, "/api/agents?scope=endpoints", viewer, "", 200, &fleet)
		if !slices.ContainsFunc(fleet, func(a models.Agent) bool {
			return a.ID == linux.ID && a.IsolationTaskStatus == "failed" && !a.IsIsolated
		}) {
			t.Fatal("fleet and endpoint isolation request status disagreed")
		}
		if err := owner.QueryRow(isolationInsert, linux.ID, "de_isolate", "pending_approval", "").Scan(&removalRequest); err != nil {
			t.Fatal(err)
		}
		isolation = read(linux.ID).IsolationRequest
		if isolation == nil || isolation.ID != removalRequest || isolation.Action != "de_isolate" || isolation.Status != "pending_approval" {
			t.Fatalf("latest removal request was missing: %+v", isolation)
		}

		var android, deviceID int
		const androidToken = "android-security-fixture"
		if err := owner.QueryRow(`INSERT INTO agents(hostname,machine_id,tenant_id,os,platform_category,token_digest)
			VALUES ($1::text,$1::text,1,'Android 15','android',sha256(convert_to($1::text,'UTF8'))) RETURNING id`, androidToken).Scan(&android); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			owner.Exec(`DELETE FROM mdm_devices WHERE agent_id=$1`, android)
			owner.Exec(`DELETE FROM agents WHERE id=$1`, android)
		})
		if err := owner.QueryRow(`INSERT INTO mdm_devices(tenant_id,agent_id,udid,platform)
			VALUES (1,$1,$2,'android') RETURNING id`, android, androidToken).Scan(&deviceID); err != nil {
			t.Fatal(err)
		}
		checkIn := fmt.Sprintf("/api/mdm/devices/%d/checkin", deviceID)
		request(t, http.MethodPut, checkIn, androidToken,
			`{"is_encrypted":true,"has_passcode":false,"vpn_active":false,"is_rooted":false,"usb_debugging_enabled":true,"security_patch_level":"2026-11-01"}`, 200, nil)
		mobile := read(android)
		check(mobile, "android_encryption", "current", &yes)
		check(mobile, "android_screen_lock", "current", &no)
		check(mobile, "android_root_signal", "current", &no)
		check(mobile, "android_developer_options", "unavailable", nil)
		if mobile.ReportedSecurityPatch == nil || *mobile.ReportedSecurityPatch != "2026-11-01" {
			t.Fatalf("missing Android security patch evidence: %+v", mobile)
		}
		request(t, http.MethodPut, checkIn, androidToken, `{}`, 200, nil)
		mobile = read(android)
		check(mobile, "android_vpn", "unavailable", nil)
		check(mobile, "android_usb_debugging", "unavailable", nil)
		if mobile.ReportedSecurityPatch != nil {
			t.Fatalf("omitted Android patch was carried forward as current: %+v", mobile)
		}
	})
	t.Run("structured AI assessment persists tenant findings", func(t *testing.T) {
		// Older inventory from another operator workflow must not satisfy the first-run freshness check.
		if _, err := owner.Exec(`
			UPDATE endpoint_processes SET collected_at=(now() AT TIME ZONE 'UTC')-interval '1 hour' WHERE tenant_id=2 AND agent_id=3;
			UPDATE endpoint_connections SET collected_at=(now() AT TIME ZONE 'UTC')-interval '1 hour' WHERE tenant_id=2 AND agent_id=3;
			UPDATE endpoint_users SET collected_at=(now() AT TIME ZONE 'UTC')-interval '1 hour' WHERE tenant_id=2 AND agent_id=3;
			UPDATE agents SET connection_snapshot_at=now()-interval '1 hour' WHERE id=3 AND tenant_id=2
		`); err != nil {
			t.Fatal(err)
		}
		const runPath = "/api/ai/anomaly/3"
		const listPath = "/api/ai/anomalies?agent_id=3"
		const viewPath = listPath + "&view=assessment"
		var mode atomic.Int32
		var calls atomic.Int32
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			var body struct {
				Format json.RawMessage `json:"format"`
				Prompt string          `json:"prompt"`
			}
			if r.Method != http.MethodPost || r.URL.Path != "/api/generate" ||
				json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Format) == 0 ||
				!strings.Contains(body.Prompt, "qa-editor") || !strings.Contains(body.Prompt, "private network, port 8443") ||
				!strings.Contains(body.Prompt, "Local account count: 1") {
				t.Error("inventory was missing from the structured provider request")
				http.Error(w, "unexpected provider request", http.StatusBadRequest)
				return
			}
			for _, secret := range []string{"fixture-private-user", "10.11.12.13", "10.14.15.16", "secret-command", "/private/", "AGENT ID"} {
				if strings.Contains(body.Prompt, secret) {
					t.Errorf("provider received private inventory field %q", secret)
					w.WriteHeader(400)
					return
				}
			}
			response := `{"findings":[{"evidence_id":1,"description":"Test inventory observation","severity":"low"}]}`
			switch mode.Load() {
			case 0:
				if calls.Load() != 1 {
					t.Error("concurrent assessment reached the provider")
					w.WriteHeader(429)
					return
				}
				// A request arriving during provider execution sees a committed run
				// receipt and cannot launch another generation for the same agent.
				req := httptest.NewRequest(http.MethodPost, runPath, nil)
				req.Header.Set("Authorization", "Bearer "+otherAdmin)
				recorder := httptest.NewRecorder()
				mux.ServeHTTP(recorder, req)
				if recorder.Code != 409 {
					t.Errorf("concurrent run returned %d: %s", recorder.Code, recorder.Body.String())
				}
			case 1:
				http.Error(w, "internal provider diagnostics", http.StatusServiceUnavailable)
				return
			case 2:
				response = `{"findings":[{"evidence_id":991,"description":"Unsupported claim","severity":"high"}]}`
			case 3:
				response = `{"findings":[]}`
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"done": true, "done_reason": "stop", "response": response})
		}))
		defer provider.Close()
		t.Setenv("LLM_PROVIDER", "ollama")
		t.Setenv("OLLAMA_URL", provider.URL)

		read := func() models.AnomalyAssessmentView {
			t.Helper()
			var view models.AnomalyAssessmentView
			res := request(t, http.MethodGet, viewPath, otherAdmin, "", 200, &view)
			if res.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatal("endpoint assessment may be cached")
			}
			return view
		}
		if initial := read(); initial.LastAttempt != nil || initial.LastComplete != nil || initial.Findings == nil {
			t.Fatalf("unexpected initial endpoint history: %+v", initial)
		}
		request(t, http.MethodPost, runPath, admin, "", 404, nil)
		request(t, http.MethodGet, viewPath, admin, "", 404, nil)
		request(t, http.MethodPost, "/api/ai/anomaly/1", viewer, "", 403, nil)
		request(t, http.MethodGet, "/api/ai/anomalies?agent_id=bad", otherAdmin, "", 400, nil)
		request(t, http.MethodPost, runPath, otherAdmin, "", 422, nil)
		if unavailable := read(); unavailable.LastAttempt.Status != "inventory_unavailable" || calls.Load() != 0 {
			t.Fatalf("no-inventory run contacted provider or lost its receipt: %+v", unavailable)
		}

		request(t, http.MethodPost, "/api/agents/processes", "tok-ccc",
			`[{"pid":21,"process_name":"/private/qa-editor","cmdline":"secret-command","cpu_percent":"0","mem_percent":"0"}]`, 200, nil)
		request(t, http.MethodPost, "/api/agents/connections?snapshot=complete", "tok-ccc",
			`[{"protocol":"TCP","local_address":"10.11.12.13:12345","remote_address":"10.14.15.16:8443","state":"ESTABLISHED"}]`, 200, nil)
		request(t, http.MethodPost, "/api/agents/users", "tok-ccc",
			`[{"username":"fixture-private-user","uid":1000,"shell":"/bin/bash"}]`, 200, nil)
		aiRole := "fixture-ai-only"
		if _, err := owner.Exec(`INSERT INTO custom_roles(tenant_id,name,permissions,created_by) VALUES (2,$1,ARRAY['run_ai_analysis'],'integration fixture')`, aiRole); err != nil {
			t.Fatal(err)
		}
		aiUser := token(2, aiRole, "fixture-assessment-user", false)
		var profile struct {
			CanRun    bool `json:"can_run_ai_analysis"`
			CanManage bool `json:"can_manage_agents"`
		}
		request(t, http.MethodGet, "/api/auth/profile", aiUser, "", 200, &profile)
		if !profile.CanRun || profile.CanManage {
			t.Fatalf("incorrect AI-specific authorization: %+v", profile)
		}

		var assessment struct {
			Assessment models.AnomalyAssessment `json:"assessment"`
			Findings   []models.AnomalyFinding  `json:"findings"`
		}
		request(t, http.MethodPost, runPath, aiUser, "", 200, &assessment)
		if len(assessment.Findings) != 1 || assessment.Findings[0].ID <= 0 ||
			assessment.Findings[0].AgentID != 3 || assessment.Findings[0].FindingType != "process" ||
			assessment.Findings[0].AssessmentID != assessment.Assessment.ID {
			t.Fatalf("incorrect assessed findings: %+v", assessment)
		}
		view := read()
		if view.LastComplete == nil || view.LastComplete.ID != assessment.Assessment.ID ||
			len(view.Findings) != 1 || view.Findings[0].ID != assessment.Findings[0].ID || calls.Load() != 1 {
			t.Fatalf("the first assessment was not committed once: %+v", view)
		}
		var articles []models.AnomalyFinding
		request(t, http.MethodGet, listPath, admin, "", 200, &articles)
		if len(articles) != 0 {
			t.Fatal("another tenant saw legacy API findings")
		}

		mode.Store(1)
		response := request(t, http.MethodPost, runPath, otherAdmin, "", 502, nil)
		if strings.Contains(response.Body.String(), "internal provider diagnostics") {
			t.Fatal("operator response disclosed upstream diagnostics")
		}
		if failed := read(); failed.LastAttempt.Status != "provider_unavailable" || len(failed.Findings) != 1 {
			t.Fatalf("provider failure replaced the completed run: %+v", failed)
		}

		mode.Store(2)
		request(t, http.MethodPost, runPath, otherAdmin, "", 502, nil)
		if invalid := read(); invalid.LastAttempt.Status != "response_invalid" || len(invalid.Findings) != 1 {
			t.Fatalf("invalid evidence ID replaced the completed run: %+v", invalid)
		}

		mode.Store(3)
		request(t, http.MethodPost, runPath, otherAdmin, "", 200, nil)
		if clear := read(); clear.LastComplete == nil || clear.LastComplete.Status != "complete" ||
			clear.LastComplete.FindingCount != 0 || len(clear.Findings) != 0 || len(clear.History) != 1 {
			t.Fatalf("explicit zero-findings assessment was not saved separately from history: %+v", clear)
		}

		for _, table := range []string{"endpoint_processes", "endpoint_users", "endpoint_connections"} {
			if _, err := owner.Exec("UPDATE " + table + " SET collected_at=now()-interval '2 hours' WHERE agent_id=3"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := owner.Exec(`UPDATE agents SET connection_snapshot_at=now()-interval '2 hours' WHERE id=3`); err != nil {
			t.Fatal(err)
		}
		before := calls.Load()
		request(t, http.MethodPost, runPath, otherAdmin, "", 422, nil)
		if stale := read(); stale.LastAttempt.Inputs[0].Status != "stale" || calls.Load() != before {
			t.Fatalf("expired endpoint snapshots reached the provider: %+v", stale)
		}
	})

	t.Run("an unavailable heartbeat battery keeps the last valid reading", func(t *testing.T) {
		var agentID int
		err := owner.QueryRow(`
			INSERT INTO agents (tenant_id, hostname, os, platform_category, machine_id, token_digest, battery_level, battery_charging)
			VALUES (2, 'android-qa-battery', 'Android 14', 'android', 'qa-battery-machine', sha256(convert_to('tok-qa-battery', 'UTF8')), 71, true)
			RETURNING id`).Scan(&agentID)
		if err != nil {
			t.Fatal(err)
		}
		path := fmt.Sprintf("/api/agents/%d", agentID)
		request(t, http.MethodPost, "/api/agents/heartbeat", "tok-qa-battery",
			fmt.Sprintf(`{"agent_id":%d,"battery_level":-1,"battery_charging":false}`, agentID), http.StatusOK, nil)
		var reading models.Agent
		request(t, http.MethodGet, path, otherAdmin, "", http.StatusOK, &reading)
		if reading.BatteryLevel == nil || *reading.BatteryLevel != 71 ||
			reading.BatteryCharging == nil || !*reading.BatteryCharging {
			t.Fatalf("unavailable telemetry cleared a stored reading: %+v", reading)
		}
		request(t, http.MethodPost, "/api/agents/heartbeat", "tok-qa-battery",
			fmt.Sprintf(`{"agent_id":%d,"battery_level":0,"battery_charging":false}`, agentID), http.StatusOK, nil)
		request(t, http.MethodGet, path, otherAdmin, "", http.StatusOK, &reading)
		if reading.BatteryLevel == nil || *reading.BatteryLevel != 0 ||
			reading.BatteryCharging == nil || *reading.BatteryCharging {
			t.Fatalf("a valid zero-percent reading was lost: %+v", reading)
		}
	})

	t.Run("agent group CRUD and tenant protection", func(t *testing.T) {
		var group struct {
			ID    int    `json:"id"`
			Name  string `json:"name"`
			Count int    `json:"agent_count"`
			IDs   []int  `json:"agent_ids"`
		}
		request(t, http.MethodPost, "/api/agent-groups", analyst, `{"name":"denied","agent_ids":[1]}`, 403, nil)
		request(t, http.MethodPost, "/api/agent-groups", admin, `{"name":"Linux group","agent_ids":[1]}`, 201, &group)
		groupPath := fmt.Sprintf("/api/agent-groups/%d", group.ID)
		request(t, http.MethodPut, groupPath, admin, `{"name":"Should roll back","agent_ids":[1,3]}`, 400, nil)
		groups := []struct {
			Name string `json:"name"`
			IDs  []int  `json:"agent_ids"`
		}{}
		request(t, http.MethodGet, "/api/agent-groups", otherAdmin, "", 200, &groups)
		if len(groups) != 0 {
			t.Fatal("another tenant read a group")
		}
		request(t, http.MethodGet, "/api/agent-groups", viewer, "", 200, &groups)
		if len(groups) != 1 || groups[0].Name != "Linux group" || len(groups[0].IDs) != 1 || groups[0].IDs[0] != 1 {
			t.Fatalf("initial group membership was not preserved: %+v", groups)
		}
		request(t, http.MethodPut, groupPath, admin, `{"name":"Database group","agent_ids":[2]}`, 200, &group)
		if group.Count != 1 || group.IDs[0] != 2 {
			t.Fatalf("group update returned incorrect membership: %+v", group)
		}
		request(t, http.MethodDelete, groupPath, otherAdmin, "", 404, nil)
		request(t, http.MethodDelete, groupPath, admin, "", 200, nil)
		request(t, http.MethodGet, "/api/agent-groups", admin, "", 200, &groups)
		if len(groups) != 0 {
			t.Fatal("deleted group remained in the list")
		}
	})

	t.Run("incident search, evidence, tasks and measurement", func(t *testing.T) {
		_, err := owner.Exec(`
			INSERT INTO incidents (tenant_id, agent_id, title, severity, description, fingerprint, created_at)
			SELECT 1, 1, 'Routine fixture '||n, 'low', 'Normal monitoring', 'inc-fixture-'||n, NOW() AT TIME ZONE 'UTC'
			FROM generate_series(1, 27) AS n;
			INSERT INTO incidents (tenant_id, title, severity, description, fingerprint, created_at)
			VALUES (1, 'Archived fixture', 'medium', 'exact 75% review', 'older-incident-fixture', NOW() AT TIME ZONE 'UTC' - INTERVAL '2 days');
			UPDATE alerts SET created_at = (SELECT created_at FROM incidents WHERE id=1) - INTERVAL '1 hour' WHERE id=1;
			INSERT INTO alert_clusters (tenant_id, cluster_key, auto_incident_id) VALUES (1, 'incident-page-fixture', 1);
			INSERT INTO alert_cluster_members (cluster_id, alert_id)
			SELECT id, 1 FROM alert_clusters WHERE cluster_key='incident-page-fixture';
		`)
		if err != nil {
			t.Fatal(err)
		}
		var filtered struct {
			Data  []models.Incident `json:"data"`
			Total int               `json:"total"`
		}
		request(t, http.MethodGet, "/api/incidents/paginated?severity=medium&q=75%25", viewer, "", 200, &filtered)
		if filtered.Total != 1 || len(filtered.Data) != 1 || filtered.Data[0].Title != "Archived fixture" || filtered.Data[0].AgentID != 0 {
			t.Fatalf("unexpected incident search result: %+v", filtered)
		}
		request(t, http.MethodGet, "/api/incidents/1/deepdive", otherAdmin, "", 404, nil)
		request(t, http.MethodPost, "/api/incidents/1/notes", analyst, `{"note":"Fixture note"}`, 200, nil)
		var task struct {
			ID        int    `json:"id"`
			Completed bool   `json:"completed"`
			CreatedAt string `json:"created_at"`
		}
		request(t, http.MethodPost, "/api/incidents/1/tasks", analyst, `{"text":"Review fixtures"}`, 201, &task)
		if task.ID < 1 || task.CreatedAt == "" {
			t.Fatalf("incomplete saved task: %+v", task)
		}
		for attempt := 0; attempt < 2; attempt++ {
			request(t, http.MethodPatch, fmt.Sprintf("/api/incidents/1/tasks/%d", task.ID), analyst, `{"completed":true}`, 200, &task)
			if !task.Completed {
				t.Fatal("repeated completion changed the task back to open")
			}
		}
		var detail struct {
			Timeline []struct {
				Title  string `json:"title"`
				Detail string `json:"detail"`
			} `json:"timeline"`
		}
		request(t, http.MethodGet, "/api/incidents/1/deepdive", viewer, "", 200, &detail)
		if len(detail.Timeline) != 3 || detail.Timeline[0].Title != "IOC Match" {
			t.Fatalf("report contains unrelated or missing timeline entries: %+v", detail.Timeline)
		}
		request(t, http.MethodPut, "/api/incidents/1/status", analyst, `{"status":"resolved"}`, 200, nil)
		var analytics struct {
			ResolutionSamples int    `json:"mttr_samples"`
			LinkSamples       int    `json:"mttd_samples"`
			Hours             string `json:"mttd_hours"`
		}
		request(t, http.MethodGet, "/api/incidents/analytics", viewer, "", 200, &analytics)
		if analytics.ResolutionSamples != 1 || analytics.LinkSamples != 1 || analytics.Hours != "1.0" {
			t.Fatalf("incorrect incident timing metrics: %+v", analytics)
		}
		request(t, http.MethodPut, "/api/incidents/1/status", analyst, `{"status":"open"}`, 200, nil)
		request(t, http.MethodGet, "/api/incidents/analytics", viewer, "", 200, &analytics)
		if analytics.ResolutionSamples != 0 {
			t.Fatal("a reopened incident still appeared in the resolution sample")
		}
	})

	t.Run("case page search and status history", func(t *testing.T) {
		var results struct {
			Data []struct {
				ID        int    `json:"id"`
				Status    string `json:"status"`
				SLAStatus string `json:"sla_status"`
			} `json:"data"`
			Total int `json:"total"`
			Page  int `json:"page"`
		}
		request(t, http.MethodGet, "/api/cases/paginated?page=9&limit=1", viewer, "", 200, &results)
		if results.Total != 2 || results.Page != 2 || len(results.Data) != 1 {
			t.Fatalf("incorrect case pagination: %+v", results)
		}
		request(t, http.MethodGet, "/api/cases/paginated?q=First", viewer, "", 200, &results)
		if results.Total != 1 || len(results.Data) != 1 || results.Data[0].ID != 1 || results.Data[0].SLAStatus != "unset" {
			t.Fatalf("incorrect case search or SLA state: %+v", results)
		}
		request(t, http.MethodPatch, "/api/cases/1", viewer, `{"status":"resolved"}`, 403, nil)
		request(t, http.MethodPatch, "/api/cases/1", analyst, `{"status":"fixture-invalid"}`, 400, nil)
		request(t, http.MethodPatch, "/api/cases/1", analyst, `{"status":"resolved"}`, 200, nil)
		request(t, http.MethodGet, "/api/cases/paginated?status=resolved", viewer, "", 200, &results)
		if results.Total != 1 || results.Data[0].Status != "resolved" || results.Data[0].SLAStatus != "ended" {
			t.Fatalf("updated status was not reflected in the case list: %+v", results)
		}
		var recorded int
		if err := owner.QueryRow(`SELECT COUNT(*) FROM case_timeline WHERE case_id=1 AND tenant_id=1
			AND event_type='status_change' AND actor='fixture-analyst'`).Scan(&recorded); err != nil || recorded != 1 {
			t.Fatalf("status history was not saved: count=%d err=%v", recorded, err)
		}
		request(t, http.MethodPatch, "/api/cases/1", analyst, `{"status":"open"}`, 200, nil)
	})

	t.Run("network flow display and anomaly enrichment", func(t *testing.T) {
		var response struct {
			Flows []struct {
				Process    string `json:"process"`
				Address    string `json:"dst_address"`
				Suspicious bool   `json:"is_suspicious"`
				DetectedAt string `json:"detected_at"`
			} `json:"flows"`
			Total int `json:"total"`
		}
		request(t, http.MethodGet, "/api/nba/flows?minutes=60", viewer, "", 200, &response)
		if response.Total != 0 || len(response.Flows) != 0 {
			t.Fatal("an empty deployment reported network traffic")
		}
		_, err := owner.Exec(`
			INSERT INTO network_connect_events (agent_id, tenant_id, comm, protocol, local_address, remote_address)
			VALUES (1, 1, 'package-updater', 'tcp', '192.0.2.4:32000', '203.0.113.22:443'),
			       (3, 2, 'other-tenant', 'tcp', '192.0.2.9:32000', '203.0.113.30:443');
			INSERT INTO network_anomalies (agent_id, tenant_id, anomaly_type, dst_ip)
			VALUES (1, 1, 'new_destination', '203.0.113.22');
		`)
		if err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, "/api/nba/flows?minutes=60&proto=tcp&host=web-01", viewer, "", 200, &response)
		if response.Total != 1 || len(response.Flows) != 1 {
			t.Fatalf("flow filters or tenant scope returned %d records", response.Total)
		}
		flow := response.Flows[0]
		if flow.Process != "package-updater" || flow.Address != "203.0.113.22:443" || !flow.Suspicious || !strings.HasSuffix(flow.DetectedAt, "Z") {
			t.Fatalf("unexpected stored flow rendering: %+v", flow)
		}
	})

	t.Run("log sources count stored receipts and preserve tenant history", func(t *testing.T) {
		const root = "/api/log-sources"
		const fixture = `{"name":"Receipt fixture","source_type":"http","device_type":"generic","format":"CEF"}`
		request(t, http.MethodPost, root, viewer, fixture, 403, nil)
		var source models.LogSource
		request(t, http.MethodPost, root, admin, fixture, 201, &source)
		if source.AgentID == nil || len(source.APIKey) != 64 || source.CreatedAt.IsZero() {
			t.Fatal("create response is missing the backing agent, key or creation timestamp")
		}
		request(t, http.MethodPost, root, admin, fixture, 409, nil)
		var identities int
		if err := owner.QueryRow("SELECT COUNT(*) FROM agents WHERE hostname = 'Receipt fixture'").Scan(&identities); err != nil || identities != 1 {
			t.Fatalf("duplicate registration left %d virtual agents, err=%v", identities, err)
		}
		detail := fmt.Sprintf("%s/%d", root, source.ID)
		request(t, http.MethodGet, detail+"/recent-logs", otherAdmin, "", 404, nil)
		request(t, http.MethodDelete, detail, otherAdmin, "", 404, nil)
		var receipt struct {
			Received int `json:"received"`
		}
		request(t, http.MethodPost, "/api/ingest", source.APIKey, `[{"message":"ready","host":"fixture"},{"message":"online"}]`, 200, &receipt)
		if receipt.Received != 2 {
			t.Fatalf("accepted count = %d", receipt.Received)
		}
		request(t, http.MethodPost, "/api/ingest", source.APIKey, `[{"message":"ready"},false]`, 400, nil)
		if _, err := owner.Exec(`INSERT INTO endpoint_logs (agent_id, tenant_id, log_source, log_message)
			VALUES (1, 1, 'Receipt fixture', 'unrelated enrolled agent')`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPut, detail, admin, `{"enabled":true,"name":"Renamed source"}`, 200, nil)
		var health struct {
			Status string  `json:"status"`
			Count  int     `json:"event_count"`
			Minute int     `json:"events_last_minute"`
			Day    int     `json:"daily_events"`
			EPS    float64 `json:"eps"`
		}
		request(t, http.MethodGet, detail+"/health", viewer, "", 200, &health)
		if health.Status != "online" || health.Day != 2 || health.Minute != 2 || health.Count != 2 || health.EPS != 2.0/60 {
			t.Fatalf("unexpected receipt health: %+v", health)
		}
		var legacyID int
		err := owner.QueryRow(`INSERT INTO log_sources (tenant_id, name, agent_id)
			VALUES (1, 'Previously linked endpoint', 1) RETURNING id`).Scan(&legacyID)
		if err != nil {
			t.Fatal(err)
		}
		legacy := fmt.Sprintf("%s/%d", root, legacyID)
		request(t, http.MethodGet, legacy+"/health", viewer, "", 200, &health)
		if health.Status != "unavailable" || health.Day != 0 {
			t.Fatalf("a legacy source counted an enrolled endpoint's logs: %+v", health)
		}
		var recent struct {
			Logs []json.RawMessage `json:"logs"`
		}
		request(t, http.MethodGet, legacy+"/recent-logs", viewer, "", 200, &recent)
		if len(recent.Logs) != 0 {
			t.Fatal("a legacy source exposed an enrolled endpoint's logs")
		}
		request(t, http.MethodDelete, legacy, admin, "", 200, nil)
		var parser struct {
			Label   string         `json:"configured_format"`
			Formats map[string]int `json:"formats"`
		}
		request(t, http.MethodGet, detail+"/parser", viewer, "", 200, &parser)
		if parser.Label != "CEF" || parser.Formats["json"] != 1 || parser.Formats["raw"] != 1 {
			t.Fatalf("parser label and observations do not match fixture: %+v", parser)
		}
		bulk := fmt.Sprintf(`{"action":"disable","ids":[%d,%d,2000000]}`, source.ID, source.ID)
		var result struct {
			Affected int `json:"affected"`
		}
		request(t, http.MethodPost, root+"/bulk", admin, bulk, 200, &result)
		if result.Affected != 1 {
			t.Fatalf("bulk change count = %d", result.Affected)
		}
		request(t, http.MethodPost, root+"/bulk", admin, bulk, 200, &result)
		if result.Affected != 0 {
			t.Fatalf("repeat bulk change count = %d", result.Affected)
		}
		request(t, http.MethodPost, "/api/ingest", source.APIKey, `{"message":"paused"}`, 401, nil)
		var sources []models.LogSource
		request(t, http.MethodGet, root, viewer, "", 200, &sources)
		if len(sources) != 1 || sources[0].Name != "Renamed source" || sources[0].DeviceType != "generic" || sources[0].APIKey != "" {
			t.Fatal("bulk operation changed source metadata or list exposed a key")
		}
		request(t, http.MethodDelete, detail, admin, "", 200, nil)
		request(t, http.MethodPost, "/api/ingest", source.APIKey, `{"message":"deleted"}`, 401, nil)
		var saved int
		if err := owner.QueryRow("SELECT COUNT(*) FROM endpoint_logs WHERE tenant_id = 1 AND agent_id = $1", *source.AgentID).Scan(&saved); err != nil || saved != 2 {
			t.Fatalf("deleted source receipt history count=%d err=%v", saved, err)
		}
		request(t, http.MethodDelete, detail, admin, "", 404, nil)
	})

	t.Run("agent auth log upload retains both sides of a NUL byte", func(t *testing.T) {
		var receipt struct {
			Received int `json:"received"`
		}
		request(t, http.MethodPost, "/api/agents/logs", "tok-aaa", `[
			{"agent_id":3,"tenant_id":2,"log_source":"auth.log","log_message":"auth receipt before\u0000after"},
			{"log_source":"auth.log","log_message":"auth receipt following line"},
			{"log_source":"auth.log","log_message":"{\"user\":\"safe\\u0000fixture\",\"message\":\"auth receipt structured\"}"}
		]`, 200, &receipt)
		if receipt.Received != 3 {
			t.Fatalf("upload acknowledged %d events, want 3", receipt.Received)
		}
		var visible, normalized, scoped int
		err := owner.QueryRow(`
			SELECT COUNT(*) FILTER (WHERE log_message = 'auth receipt before␀after'),
			       COUNT(*) FILTER (WHERE parsed_fields->>'user' = 'safe␀fixture'),
			       COUNT(*) FILTER (WHERE agent_id = 1 AND tenant_id = 1)
			FROM endpoint_logs
			WHERE log_message LIKE '%auth receipt %'
		`).Scan(&visible, &normalized, &scoped)
		if err != nil || visible != 1 || normalized != 1 || scoped != 3 {
			t.Fatalf("log persistence visible=%d parsed=%d agent scoped=%d err=%v", visible, normalized, scoped, err)
		}
	})

	t.Run("Windows agent log retries only publish newly stored records", func(t *testing.T) {
		t.Setenv("XCLOAK_REDACT_LOG_IDENTIFIERS", "true")
		indexed := make(chan []models.Log, 10)
		previousHook := repositories.PostSaveHook
		repositories.PostSaveHook = func(logs []models.Log) { indexed <- logs }
		t.Cleanup(func() { repositories.PostSaveHook = previousHook })

		makeLog := func(at string) models.Log {
			return models.Log{AgentID: 1, TenantID: 1, LogSource: "Security",
				LogMessage: "Event ID: 4624\nEvent Record ID: 19601\nLog Name: Security\nTime Created: " +
					at + "\nTarget Account Name: receipt-operator\nSource Network Address: 192.0.2.65"}
		}
		post := func(token string, logs []models.Log, wantStatus, wantStored int) {
			t.Helper()
			payload, err := json.Marshal(logs)
			if err != nil {
				t.Fatal(err)
			}
			if wantStatus != http.StatusOK {
				request(t, http.MethodPost, "/api/agents/logs", token, string(payload), wantStatus, nil)
				return
			}
			var receipt struct {
				Received   int `json:"received"`
				Stored     int `json:"stored"`
				Duplicates int `json:"duplicates"`
			}
			request(t, http.MethodPost, "/api/agents/logs", token, string(payload), wantStatus, &receipt)
			if receipt.Received != len(logs) || receipt.Stored != wantStored || receipt.Duplicates != len(logs)-wantStored {
				t.Fatalf("unexpected acknowledgment for %d inputs: %+v", len(logs), receipt)
			}
		}

		log := makeLog("2026-12-16T08:00:00.1234567Z")
		post("tok-bbb", []models.Log{log, log}, http.StatusOK, 1)
		post("tok-bbb", []models.Log{makeLog("2026-12-16T13:30:00.123456700+05:30")}, http.StatusOK, 0)
		post("tok-ccc", []models.Log{log}, http.StatusOK, 1)

		later := makeLog("2026-12-16T09:00:00Z")
		bad := models.Log{LogSource: strings.Repeat("é", 101), LogMessage: "reject this batch fixture"}
		post("tok-bbb", []models.Log{later, bad}, http.StatusBadRequest, 0)
		if _, err := owner.Exec(`ALTER TABLE endpoint_logs ADD CONSTRAINT fixture_reject_auth_batch
			CHECK (log_message <> 'reject this batch fixture')`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`ALTER TABLE endpoint_logs DROP CONSTRAINT fixture_reject_auth_batch`); err != nil {
				t.Error(err)
			}
		})
		bad.LogSource = "auth.log"
		post("tok-bbb", []models.Log{later, bad}, http.StatusInternalServerError, 0)
		post("tok-bbb", []models.Log{later}, http.StatusOK, 1)
		legacy := models.Log{LogSource: "auth.log", LogMessage: "identical messages from an agent without record identity"}
		post("tok-bbb", []models.Log{legacy, legacy}, http.StatusOK, 2)

		published := map[int]int{}
		for range 4 {
			select {
			case logs := <-indexed:
				published[len(logs)]++
			case <-time.After(2 * time.Second):
				t.Fatal("new logs were not published")
			}
		}
		if published[1] != 3 || published[2] != 1 {
			t.Fatalf("unexpected published batch sizes: %v", published)
		}
		select {
		case logs := <-indexed:
			t.Fatalf("published a duplicate or rolled-back log: %v", logs)
		case <-time.After(50 * time.Millisecond):
		}

		var windows, otherTenant, exposed int
		err := owner.QueryRow(`
			SELECT COUNT(*), COUNT(*) FILTER (WHERE tenant_id = 2 AND agent_id = 3),
			       COUNT(*) FILTER (WHERE log_message LIKE '%receipt-operator%' OR log_message LIKE '%192.0.2.65%')
			FROM endpoint_logs WHERE parsed_fields->>'event_record_id' = '19601'
		`).Scan(&windows, &otherTenant, &exposed)
		if err != nil || windows != 3 || otherTenant != 1 || exposed != 0 {
			t.Fatalf("persisted=%d tenant two=%d exposed=%d err=%v", windows, otherTenant, exposed, err)
		}
		err = database.WithTenantTx(context.Background(), 1, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT COUNT(*) FROM agent_log_receipts`).Scan(&windows)
		})
		if err != nil || windows != 2 {
			t.Fatalf("tenant one receipt count=%d err=%v", windows, err)
		}
		var history []struct {
			Username  string     `json:"username"`
			Status    string     `json:"status"`
			Timestamp time.Time  `json:"timestamp"`
			EventAt   *time.Time `json:"event_at"`
		}
		request(t, http.MethodGet, "/api/agents/2/login-history", admin, "", http.StatusOK, &history)
		if len(history) != 4 {
			t.Fatalf("login history shows %d rows, want 2 Windows records and 2 legacy records", len(history))
		}
		var successes int
		reportedTimes := map[string]bool{}
		for _, row := range history {
			if row.Status != "success" {
				if row.EventAt != nil {
					t.Fatalf("older log was assigned an event time: %+v", row)
				}
				continue
			}
			successes++
			if row.Username != "[redacted]" {
				t.Fatalf("login history exposed the Windows username: %+v", row)
			}
			if row.EventAt == nil || row.EventAt.Equal(row.Timestamp) || row.Timestamp.IsZero() {
				t.Fatalf("login history did not distinguish event and receipt times: %+v", row)
			}
			reportedTimes[row.EventAt.Format(time.RFC3339Nano)] = true
		}
		if successes != 2 {
			t.Fatalf("login history shows %d successful Windows records, want 2", successes)
		}
		if !reportedTimes["2026-12-16T08:00:00.1234567Z"] || !reportedTimes["2026-12-16T09:00:00Z"] {
			t.Fatalf("login history changed the reported event times: %v", reportedTimes)
		}
		request(t, http.MethodGet, "/api/agents/2/login-history", otherAdmin, "", http.StatusNotFound, nil)
		var authLogs []struct {
			LogSource string `json:"log_source"`
		}
		request(t, http.MethodGet, "/api/agents/2/auth-logs", admin, "", http.StatusOK, &authLogs)
		if len(authLogs) != 4 {
			t.Fatalf("agent authentication log shows %d rows, want 4", len(authLogs))
		}
		request(t, http.MethodGet, "/api/agents/2/auth-logs", otherAdmin, "", http.StatusNotFound, nil)
		request(t, http.MethodGet, "/api/agents/2/auth-logs", viewer, "", http.StatusForbidden, nil)
		var viewerWindows []struct {
			Status  string
			EventAt *time.Time `json:"event_at"`
		}
		request(t, http.MethodGet, "/api/agents/2/login-history", viewer, "", 200, &viewerWindows)
		var observed int
		for _, row := range viewerWindows {
			if row.Status == "success" && row.EventAt != nil {
				observed++
			}
		}
		if observed != 2 {
			t.Fatalf("viewer history shows %d timed Windows successes, want 2", observed)
		}
	})

	t.Run("Linux agent log retries stay scoped and searchable", func(t *testing.T) {
		const message = "Linux auth retry fixture 042"
		makeLog := func(id string) string {
			return fmt.Sprintf(`{"agent_id":3,"tenant_id":2,"log_source":"auth.log","log_message":%q,"event_uid":%q}`,
				message, "linux-file-v1:"+strings.Repeat(id, 64))
		}
		post := func(token, batch string, wantStored, wantDuplicates int) {
			t.Helper()
			var receipt struct {
				Received, Stored, Duplicates int
			}
			request(t, http.MethodPost, "/api/agents/logs", token, "["+batch+"]", 200, &receipt)
			if receipt.Received != wantStored+wantDuplicates || receipt.Stored != wantStored || receipt.Duplicates != wantDuplicates {
				t.Fatalf("unexpected counted receipt: %+v", receipt)
			}
		}
		first, second := makeLog("a"), makeLog("b")
		request(t, http.MethodPost, "/api/agents/logs", "tok-aaa", "["+first+","+makeLog("z")+"]", 400, nil)
		request(t, http.MethodPost, "/api/agents/logs", "tok-aaa",
			"["+strings.Replace(first, `"auth.log"`, `"Security"`, 1)+"]", 400, nil)
		post("tok-aaa", first+","+second, 2, 0)
		post("tok-aaa", first+","+second, 0, 2)
		post("tok-ccc", first, 1, 0)

		query := "/api/logs/search?q=" + url.QueryEscape(`log_source:auth.log AND log_message:"`+message+`"`)
		for _, tc := range []struct {
			token       string
			want, agent int
		}{{analyst, 2, 1}, {otherAdmin, 1, 3}} {
			var matches services.LogSearchResult
			request(t, http.MethodGet, query, tc.token, "", 200, &matches)
			if matches.Total != tc.want || len(matches.Logs) != tc.want {
				t.Fatalf("search returned %d matches and %d rows, want %d", matches.Total, len(matches.Logs), tc.want)
			}
			for _, log := range matches.Logs {
				if log.AgentID != tc.agent || log.LogMessage != message {
					t.Fatalf("unexpected log in search: %+v", log)
				}
			}
		}
		post("tok-aaa", `{"log_source":"auth.log","log_message":"{\"user\":\"receipt-private-user\",\"src_ip\":\"192.0.2.7\",\"auth_method\":\"receipt-private-method\",\"auth_result\":\"receipt-private-result\"}"}`, 1, 0)
		var viewerRows []map[string]json.RawMessage
		response := request(t, http.MethodGet, "/api/agents/1/login-history", viewer, "", 200, &viewerRows)
		if response.Header().Get("Cache-Control") != "private, no-store" || len(viewerRows) == 0 {
			t.Fatal("viewer login history must include uncached metadata")
		}
		for _, row := range viewerRows {
			for _, field := range []string{"username", "tty", "ip", "message"} {
				if _, found := row[field]; found {
					t.Fatalf("viewer login history exposed %s", field)
				}
			}
			if strings.Contains(string(row["method"]), "receipt-private") || strings.Contains(string(row["status"]), "receipt-private") {
				t.Fatal("a log supplied private data in a viewer metadata field")
			}
		}
		request(t, http.MethodGet, "/api/agents/3/login-history", viewer, "", 404, nil)
	})

	t.Run("journal authentication receipts appear in login history and log search", func(t *testing.T) {
		const occurred = "2026-12-16T08:02:03.123456Z"
		ssh := "<86>1 " + occurred + " fixture-linux sshd 41 - - Accepted publickey for journal-fixture from 192.0.2.9 port 22 ssh2"
		sudo := "<86>1 " + occurred + " fixture-linux sudo 42 - - journal-fixture : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true"
		event := func(id, message string) string {
			return fmt.Sprintf(`{"log_source":"journal.auth","log_message":%q,"event_uid":%q}`,
				message, "linux-journal-v1:"+strings.Repeat(id, 64))
		}
		payload := "[" + event("c", ssh) + "," + event("d", sudo) + "]"
		request(t, http.MethodPost, "/api/agents/logs", "tok-aaa",
			strings.Replace(payload, "linux-journal-v1:", "linux-file-v1:", 1), 400, nil)
		for _, expectedStored := range []int{2, 0} {
			var receipt struct{ Received, Stored, Duplicates int }
			request(t, http.MethodPost, "/api/agents/logs", "tok-aaa", payload, 200, &receipt)
			if receipt.Received != 2 || receipt.Stored != expectedStored || receipt.Duplicates != 2-expectedStored {
				t.Fatalf("journal receipt = %+v, expected %d stored", receipt, expectedStored)
			}
		}

		var history []struct {
			Username string
			Status   string
			Method   string
			Message  string
			EventAt  time.Time `json:"event_at"`
		}
		request(t, http.MethodGet, "/api/agents/1/login-history", analyst, "", 200, &history)
		var sawSSH, sawSudo int
		for _, row := range history {
			switch row.Message {
			case ssh:
				sawSSH++
				if row.Username != "journal-fixture" || row.Status != "success" || row.Method != "publickey" ||
					row.EventAt.Format(time.RFC3339Nano) != occurred {
					t.Fatalf("incorrect journal login entry: %+v", row)
				}
			case sudo:
				sawSudo++
				if row.Username != "journal-fixture" || row.EventAt.Format(time.RFC3339Nano) != occurred {
					t.Fatalf("incorrect journal sudo entry: %+v", row)
				}
			}
		}
		if sawSSH != 1 || sawSudo != 1 {
			t.Fatalf("login history journal counts: SSH=%d sudo=%d", sawSSH, sawSudo)
		}
		var viewerRows []struct{ Username, Message string }
		request(t, http.MethodGet, "/api/agents/1/login-history", viewer, "", 200, &viewerRows)
		for _, row := range viewerRows {
			if row.Username != "" || row.Message != "" {
				t.Fatal("login history exposed journal identity or raw text to a viewer")
			}
		}

		query := "/api/logs/search?q=" + url.QueryEscape("log_source:journal.auth")
		for _, tc := range []struct {
			token string
			want  int
		}{{analyst, 2}, {otherAdmin, 0}} {
			var matches services.LogSearchResult
			request(t, http.MethodGet, query, tc.token, "", 200, &matches)
			if matches.Total != tc.want || len(matches.Logs) != tc.want {
				t.Fatalf("journal search got %d matches and %d rows, want %d", matches.Total, len(matches.Logs), tc.want)
			}
		}
		services.AnalyzeTenant(1)
		var logins, sudoEvents int
		err := owner.QueryRow(`
			SELECT COUNT(*) FILTER (WHERE event_type = 'login'),
			       COUNT(*) FILTER (WHERE event_type = 'sudo')
			FROM ueba_events WHERE tenant_id = 1 AND agent_id = 1 AND username = 'journal-fixture'
		`).Scan(&logins, &sudoEvents)
		if err != nil || logins != 1 || sudoEvents != 1 {
			t.Fatalf("journal behavior analytics: login=%d sudo=%d err=%v", logins, sudoEvents, err)
		}
	})

	t.Run("team invitation provisions one usable account", func(t *testing.T) {
		t.Setenv("SMTP_HOST", "")
		t.Setenv("APP_URL", "https://suite.example.test")

		const invitePath = "/api/users/invite"
		const resetPath = "/api/auth/reset-password"
		const payload = `{"username":"invite-qa","email":"invite-qa@example.test","role":"analyst"}`
		request(t, http.MethodPost, invitePath, viewer, payload, http.StatusForbidden, nil)
		request(t, http.MethodPost, invitePath, admin, `{"username":"invalid","email":"invalid","role":"admin"}`, http.StatusBadRequest, nil)
		var invitation struct {
			Link      string    `json:"invite_link"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		response := request(t, http.MethodPost, invitePath, admin, payload, http.StatusOK, &invitation)
		if response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("the invitation response must not be cached")
		}
		link, err := url.Parse(invitation.Link)
		if err != nil || link.Scheme != "https" || link.Host != "suite.example.test" || link.Path != "/reset-password" {
			t.Fatal("expected a setup link on the configured application origin")
		}
		token := link.Query().Get("token")
		if len(token) != 64 || time.Until(invitation.ExpiresAt) < 6*24*time.Hour || time.Until(invitation.ExpiresAt) > 7*24*time.Hour {
			t.Fatal("expected a valid token and a seven-day expiry")
		}
		request(t, http.MethodPost, invitePath, admin, payload, http.StatusConflict, nil)
		request(t, http.MethodPost, "/api/auth/forgot-password", "", `{"email":"invite-qa@example.test"}`, http.StatusOK, nil)
		request(t, http.MethodPost, resetPath, "", fmt.Sprintf(`{"token":%q,"new_password":"weak"}`, token), http.StatusBadRequest, nil)

		var id, tenantID int
		var role string
		if err := owner.QueryRow(`SELECT id, tenant_id, role FROM users WHERE username = 'invite-qa'`).Scan(&id, &tenantID, &role); err != nil || tenantID != 1 || role != "analyst" {
			t.Fatalf("invite stored with tenant %d and role %q: %v", tenantID, role, err)
		}
		togglePath := fmt.Sprintf("/api/users/%d/toggle", id)
		request(t, http.MethodPatch, togglePath, otherAdmin, `{"is_active":false}`, http.StatusNotFound, nil)
		request(t, http.MethodPatch, togglePath, admin, `{"is_active":false}`, http.StatusOK, nil)
		const firstPassword = "Fixture-Invite-QA-59!"
		request(t, http.MethodPost, resetPath, "", fmt.Sprintf(`{"token":%q,"new_password":%q}`, token, firstPassword), http.StatusBadRequest, nil)
		request(t, http.MethodPatch, togglePath, admin, `{"is_active":true}`, http.StatusOK, nil)

		type resetResult struct {
			password string
			status   int
		}
		results := make(chan resetResult, 2)
		for _, password := range []string{firstPassword, "Fixture-Concurrent-QA-83!"} {
			go func(password string) {
				body := fmt.Sprintf(`{"token":%q,"new_password":%q}`, token, password)
				req := httptest.NewRequest(http.MethodPost, resetPath, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				mux.ServeHTTP(response, req)
				results <- resetResult{password, response.Code}
			}(password)
		}
		first, second := <-results, <-results
		if first.status == http.StatusBadRequest {
			first, second = second, first
		}
		if first.status != http.StatusOK || second.status != http.StatusBadRequest {
			t.Fatalf("concurrent redemptions returned %d and %d", first.status, second.status)
		}
		request(t, http.MethodPost, resetPath, "", fmt.Sprintf(`{"token":%q,"new_password":%q}`, token, firstPassword), http.StatusBadRequest, nil)
		response = request(t, http.MethodPost, "/api/auth/login", "", fmt.Sprintf(`{"username":"invite-qa","password":%q}`, first.password), http.StatusOK, nil)
		signedIn := false
		for _, cookie := range response.Result().Cookies() {
			if cookie.Name == "token" && cookie.Value != "" && cookie.HttpOnly {
				signedIn = true
			}
		}
		if !signedIn {
			t.Fatal("sign-in did not set the browser's HttpOnly access cookie")
		}

		t.Setenv("SMTP_HOST", "127.0.0.1")
		t.Setenv("SMTP_PORT", "65536")
		t.Setenv("SMTP_FROM", "XCloak <suite@example.test>")
		var fallback struct {
			Link      string    `json:"invite_link"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		request(t, http.MethodPost, invitePath, admin, `{"username":"invite-fallback-qa","email":"fallback@example.test","role":"viewer"}`, http.StatusOK, &fallback)
		fallbackLink, err := url.Parse(fallback.Link)
		if err != nil || fallbackLink.Host != "suite.example.test" || len(fallbackLink.Query().Get("token")) != 64 ||
			time.Until(fallback.ExpiresAt) < 23*time.Hour || time.Until(fallback.ExpiresAt) > 24*time.Hour {
			t.Fatal("failed email delivery should produce a manual link with the original 24-hour expiry")
		}
	})

	t.Run("team invitation provisions a new tenant administrator", func(t *testing.T) {
		t.Setenv("SMTP_HOST", "")
		t.Setenv("APP_URL", "https://suite.example.test")
		platformAdmin := token(1, "admin", "fixture-platform-admin", true)
		const endpoint = "/api/platform/tenants"
		const payload = `{"name":"Pilot Invite QA","slug":"pilot-invite-qa","admin_username":"pilot-invite-qa","admin_email":"pilot-invite-qa@example.test"}`
		request(t, http.MethodPost, endpoint, admin, payload, http.StatusForbidden, nil)
		var result struct {
			Tenant models.Tenant `json:"tenant"`
			Link   string        `json:"invite_link"`
		}
		response := request(t, http.MethodPost, endpoint, platformAdmin, payload, http.StatusOK, &result)
		link, err := url.Parse(result.Link)
		if err != nil || link.Host != "suite.example.test" || len(link.Query().Get("token")) != 64 ||
			result.Tenant.Slug != "pilot-invite-qa" || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("new tenant should return an uncached administrator invitation on the Suite origin")
		}
		var adminTenant int
		var role string
		if err := owner.QueryRow(`SELECT tenant_id, role FROM users WHERE username = 'pilot-invite-qa'`).Scan(&adminTenant, &role); err != nil ||
			adminTenant != result.Tenant.ID || role != "admin" {
			t.Fatalf("first administrator stored in tenant %d with role %q: %v", adminTenant, role, err)
		}
		request(t, http.MethodPost, endpoint, platformAdmin, `{"name":"Duplicate Invite QA","slug":"duplicate-invite-qa","admin_username":"pilot-invite-qa","admin_email":"duplicate@example.test"}`, http.StatusBadRequest, nil)
		var exists bool
		if err := owner.QueryRow(`SELECT EXISTS (SELECT 1 FROM tenants WHERE slug = 'duplicate-invite-qa')`).Scan(&exists); err != nil || exists {
			t.Fatalf("failed first administrator invite left an inaccessible tenant: %v", err)
		}
	})

	t.Run("password recovery returns the same response for known and unknown addresses", func(t *testing.T) {
		t.Setenv("SMTP_HOST", "")
		const endpoint = "/api/auth/forgot-password"
		request(t, http.MethodPost, endpoint, "", `{"email":"invalid address"}`, http.StatusBadRequest, nil)
		known := request(t, http.MethodPost, endpoint, "", `{"email":"fixture-admin@example.test"}`, http.StatusOK, nil)
		unknown := request(t, http.MethodPost, endpoint, "", `{"email":"missing-fixture@example.test"}`, http.StatusOK, nil)
		if known.Body.String() != unknown.Body.String() || known.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("recovery should return the same uncached response regardless of account existence")
		}
	})

	t.Run("authenticator enrollment preserves and protects the active factor", func(t *testing.T) {
		hash, err := bcrypt.GenerateFromPassword([]byte("Fixture-TOTP-QA-53!"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		var userID int
		err = owner.QueryRow(`INSERT INTO users (username, email, password_hash, role, tenant_id)
			VALUES ('totp-qa', 'totp-qa@example.test', $1, 'viewer', 1) RETURNING id`, string(hash)).Scan(&userID)
		if err != nil {
			t.Fatal(err)
		}
		const login = "/api/auth/login"
		const loginBody = `{"username":"totp-qa","password":"Fixture-TOTP-QA-53!"}`
		const loginEmailBody = `{"email":"totp-qa@example.test","password":"Fixture-TOTP-QA-53!"}`
		const setup = "/api/auth/2fa/setup"
		const verify = "/api/auth/2fa/verify"
		const statusPath = "/api/auth/2fa/status"
		const otpLogin = "/api/auth/login/2fa"
		const profile = "/api/auth/profile"
		cookie := func(result *httptest.ResponseRecorder, name string) string {
			t.Helper()
			for _, c := range result.Result().Cookies() {
				if c.Name == name && c.Value != "" {
					return c.Value
				}
			}
			t.Fatalf("expected cookie %s", name)
			return ""
		}
		old := request(t, http.MethodPost, login, "", loginBody, http.StatusOK, nil)
		oldAccess, oldRefresh := cookie(old, "token"), cookie(old, "refresh_token")
		var enrollment struct {
			Secret    string    `json:"secret"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		request(t, http.MethodPost, setup, oldAccess, "", http.StatusOK, &enrollment)
		if enrollment.Secret == "" || time.Until(enrollment.ExpiresAt) < 9*time.Minute {
			t.Fatal("setup did not provide the key and its 10-minute expiry")
		}
		var status struct{ Enabled bool }
		request(t, http.MethodGet, statusPath, oldAccess, "", http.StatusOK, &status)
		if status.Enabled {
			t.Fatal("starting setup must not enable MFA")
		}
		if _, err := owner.Exec(`UPDATE users SET totp_setup_expires_at=NOW()-interval '1 second' WHERE id=$1`, userID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPost, verify, oldAccess, `{"code":"123456"}`, http.StatusConflict, nil)
		request(t, http.MethodPost, setup, oldAccess, "", http.StatusOK, &enrollment)
		codeAt := fixtureTOTPCodes(t, enrollment.Secret)

		// Leave room to submit the previous step, then the current and next steps.
		if remaining := 30 - time.Now().Unix()%30; remaining < 3 {
			time.Sleep(time.Duration(remaining) * time.Second)
		}
		step := time.Now().Unix() / 30
		confirm := request(t, http.MethodPost, verify, oldAccess, fmt.Sprintf(`{"code":%q}`, codeAt(step-1)), http.StatusOK, nil)
		active := cookie(confirm, "token")
		request(t, http.MethodGet, profile, oldAccess, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, "/api/auth/refresh", oldRefresh, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, profile, active, "", http.StatusOK, nil)
		request(t, http.MethodPost, setup, active, "", http.StatusConflict, nil)
		request(t, http.MethodGet, statusPath, active, "", http.StatusOK, &status)
		if !status.Enabled {
			t.Fatal("a second setup request disabled MFA")
		}

		getTemp := func(body string) string {
			t.Helper()
			var challenge struct {
				Needs2FA bool   `json:"needs_2fa"`
				Temp     string `json:"temp_token"`
			}
			result := request(t, http.MethodPost, login, "", body, http.StatusOK, &challenge)
			if !challenge.Needs2FA || challenge.Temp == "" || len(result.Result().Cookies()) > 0 {
				t.Fatal("password-only login must issue only a second-factor challenge")
			}
			return challenge.Temp
		}
		temp := getTemp(loginEmailBody)
		body := fmt.Sprintf(`{"temp_token":%q,"code":%q}`, temp, codeAt(step))
		app.SetMaxOpenConns(2)
		t.Cleanup(func() { app.SetMaxOpenConns(1) })
		start := make(chan struct{})
		results := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() {
				req := httptest.NewRequest(http.MethodPost, otpLogin, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				<-start
				mux.ServeHTTP(w, req)
				results <- w
			}()
		}
		close(start)
		accepted, rejected := <-results, <-results
		if accepted.Code != http.StatusOK {
			accepted, rejected = rejected, accepted
		}
		if accepted.Code != http.StatusOK || rejected.Code != http.StatusConflict {
			t.Fatalf("same authenticator code produced statuses %d and %d", accepted.Code, rejected.Code)
		}
		secondAccess := cookie(accepted, "token")
		request(t, http.MethodGet, profile, secondAccess, "", http.StatusOK, nil)
		request(t, http.MethodDelete, "/api/auth/2fa", active, fmt.Sprintf(`{"code":%q}`, codeAt(step)), http.StatusConflict, nil)

		policy, err := repositories.GetSecurityPolicy(1)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := repositories.UpsertSecurityPolicy(policy); err != nil {
				t.Error(err)
			}
		})
		testPolicy := policy
		testPolicy.MaxFailedLogins = 3
		if err := repositories.UpsertSecurityPolicy(testPolicy); err != nil {
			t.Fatal(err)
		}
		wrong := "000000"
		for n := 0; wrong == codeAt(step-1) || wrong == codeAt(step) || wrong == codeAt(step+1) || wrong == codeAt(step+2); n++ {
			wrong = fmt.Sprintf("%06d", n+1)
		}
		wrongAttempt := func(temp string, want int) {
			request(t, http.MethodPost, otpLogin, "", fmt.Sprintf(`{"temp_token":%q,"code":%q}`, temp, wrong), want, nil)
		}
		wrongAttempt(temp, http.StatusUnauthorized)
		wrongAttempt(temp, http.StatusUnauthorized)
		temp = getTemp(loginBody)
		wrongAttempt(temp, http.StatusUnauthorized)
		wrongAttempt(temp, http.StatusTooManyRequests)
		request(t, http.MethodPost, login, "", loginEmailBody, http.StatusTooManyRequests, nil)
		if _, err := owner.Exec(`UPDATE users SET totp_locked_until=NOW() - interval '1 second' WHERE id=$1`, userID); err != nil {
			t.Fatal(err)
		}

		disable := request(t, http.MethodDelete, "/api/auth/2fa", active, fmt.Sprintf(`{"code":%q}`, codeAt(step+1)), http.StatusOK, nil)
		request(t, http.MethodGet, profile, secondAccess, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, statusPath, cookie(disable, "token"), "", http.StatusOK, &status)
		if status.Enabled {
			t.Fatal("successful removal did not disable MFA")
		}
	})

	t.Run("recovery codes replace an authenticator once without granting early access", func(t *testing.T) {
		hash, err := bcrypt.GenerateFromPassword([]byte("Fixture-Recovery-QA-72!"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		var id int
		err = owner.QueryRow(`INSERT INTO users (username, email, password_hash, role, tenant_id)
			VALUES ('mfa-recovery-qa', 'mfa-recovery-qa@example.test', $1, 'viewer', 1) RETURNING id`, string(hash)).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		const login = "/api/auth/login"
		const profile = "/api/auth/profile"
		const recovery = "/api/auth/login/2fa/recovery"
		const credentials = `{"username":"mfa-recovery-qa","password":"Fixture-Recovery-QA-72!"}`
		cookie := func(w *httptest.ResponseRecorder, name string) string {
			t.Helper()
			for _, c := range w.Result().Cookies() {
				if c.Name == name && c.Value != "" {
					return c.Value
				}
			}
			t.Fatalf("missing %s cookie", name)
			return ""
		}
		challenge := func() string {
			t.Helper()
			var result struct {
				Temp string `json:"temp_token"`
			}
			request(t, http.MethodPost, login, "", credentials, http.StatusOK, &result)
			if result.Temp == "" {
				t.Fatal("password sign-in must ask for a second factor")
			}
			return result.Temp
		}
		access := cookie(request(t, http.MethodPost, login, "", credentials, http.StatusOK, nil), "token")
		var setup struct{ Secret string }
		request(t, http.MethodPost, "/api/auth/2fa/setup", access, "", http.StatusOK, &setup)
		originalCodes := fixtureTOTPCodes(t, setup.Secret)
		if remaining := 30 - time.Now().Unix()%30; remaining < 3 {
			time.Sleep(time.Duration(remaining) * time.Second)
		}
		step := time.Now().Unix() / 30
		var issued struct {
			Codes []string `json:"recovery_codes"`
		}
		enabled := request(t, http.MethodPost, "/api/auth/2fa/verify", access,
			fmt.Sprintf(`{"code":%q}`, originalCodes(step-1)), http.StatusOK, &issued)
		if len(issued.Codes) != 8 || enabled.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("enrollment must return an uncached set of recovery codes")
		}
		var digests pq.StringArray
		if err := owner.QueryRow(`SELECT totp_recovery_hashes FROM users WHERE id=$1`, id).Scan(&digests); err != nil {
			t.Fatal(err)
		}
		wantDigest, ok := services.TOTPRecoveryDigest(issued.Codes[0])
		if !ok || len(digests) != 8 || digests[0] != wantDigest || digests[0] == issued.Codes[0] {
			t.Fatal("the database should store only recovery-code digests")
		}
		var rotated struct {
			Codes []string `json:"recovery_codes"`
		}
		oldAccess := cookie(enabled, "token")
		rotatedResponse := request(t, http.MethodPost, "/api/auth/2fa/recovery-codes", oldAccess,
			fmt.Sprintf(`{"code":%q}`, originalCodes(step)), http.StatusOK, &rotated)
		if len(rotated.Codes) != 8 {
			t.Fatal("replacement should produce a full code set")
		}
		access = cookie(rotatedResponse, "token")
		refresh := cookie(rotatedResponse, "refresh_token")
		request(t, http.MethodGet, profile, oldAccess, "", http.StatusUnauthorized, nil)

		_, err = owner.Exec(`INSERT INTO users (username, email, password_hash, role, tenant_id, totp_enabled, totp_secret)
			VALUES ('other-recovery-qa', 'other-recovery-qa@example.test', $1, 'viewer', 2, TRUE, $2)`, string(hash), setup.Secret)
		if err != nil {
			t.Fatal(err)
		}
		var otherChallenge struct {
			Temp string `json:"temp_token"`
		}
		request(t, http.MethodPost, login, "", `{"username":"other-recovery-qa","password":"Fixture-Recovery-QA-72!"}`, http.StatusOK, &otherChallenge)
		if otherChallenge.Temp == "" {
			t.Fatal("the other tenant's account did not enter second-factor verification")
		}
		request(t, http.MethodPost, recovery, "", fmt.Sprintf(`{"temp_token":%q,"recovery_code":%q}`, otherChallenge.Temp, rotated.Codes[0]), http.StatusUnauthorized, nil)

		temp := challenge()
		request(t, http.MethodPost, recovery, "", fmt.Sprintf(`{"temp_token":%q,"recovery_code":%q}`, temp, issued.Codes[0]), http.StatusUnauthorized, nil)
		body := fmt.Sprintf(`{"temp_token":%q,"recovery_code":%q}`, temp, strings.ToLower(rotated.Codes[0]))
		app.SetMaxOpenConns(2)
		t.Cleanup(func() { app.SetMaxOpenConns(1) })
		start := make(chan struct{})
		results := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() {
				req := httptest.NewRequest(http.MethodPost, recovery, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				<-start
				mux.ServeHTTP(w, req)
				results <- w
			}()
		}
		close(start)
		first, second := <-results, <-results
		if first.Code != http.StatusOK {
			first, second = second, first
		}
		if first.Code != http.StatusOK || second.Code != http.StatusUnauthorized || len(first.Result().Cookies()) > 0 {
			t.Fatalf("recovery redemption produced statuses %d and %d", first.Code, second.Code)
		}
		var grant struct {
			Token string `json:"recovery_token"`
		}
		if err := json.Unmarshal(first.Body.Bytes(), &grant); err != nil || grant.Token == "" {
			t.Fatal("recovery must return a restricted replacement credential")
		}
		request(t, http.MethodGet, profile, grant.Token, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, profile, access, "", http.StatusOK, nil)
		request(t, http.MethodPost, recovery+"/setup", "", fmt.Sprintf(`{"recovery_token":%q}`, temp), http.StatusUnauthorized, nil)
		var pending struct{ Secret string }
		request(t, http.MethodPost, recovery+"/setup", "", fmt.Sprintf(`{"recovery_token":%q}`, grant.Token), http.StatusOK, &pending)
		if pending.Secret == setup.Secret {
			t.Fatal("replacement did not generate an independent authenticator")
		}
		var activeSecret string
		if err := owner.QueryRow(`SELECT totp_secret FROM users WHERE id=$1`, id).Scan(&activeSecret); err != nil || activeSecret != setup.Secret {
			t.Fatal("starting replacement changed the active authenticator")
		}
		newCodes := fixtureTOTPCodes(t, pending.Secret)
		nowStep := time.Now().Unix() / 30
		verifyBody := fmt.Sprintf(`{"recovery_token":%q,"code":%q}`, grant.Token, newCodes(nowStep-1))
		verified := request(t, http.MethodPost, recovery+"/verify", "", verifyBody, http.StatusOK, &issued)
		if len(issued.Codes) != 8 || verified.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("replacement should issue a fresh, uncached code set")
		}
		request(t, http.MethodPost, recovery+"/verify", "", verifyBody, http.StatusUnauthorized, nil)
		request(t, http.MethodGet, profile, access, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, "/api/auth/refresh", refresh, "", http.StatusUnauthorized, nil)
		freshTemp := challenge()
		request(t, http.MethodPost, recovery, "", fmt.Sprintf(`{"temp_token":%q,"recovery_code":%q}`, freshTemp, rotated.Codes[1]), http.StatusUnauthorized, nil)
		signedIn := request(t, http.MethodPost, "/api/auth/login/2fa", "", fmt.Sprintf(`{"temp_token":%q,"code":%q}`, freshTemp, newCodes(nowStep)), http.StatusOK, nil)
		request(t, http.MethodGet, profile, cookie(signedIn, "token"), "", http.StatusOK, nil)
	})

	t.Run("organization MFA gates console sessions and requires an SSO second factor", func(t *testing.T) {
		if os.Getenv("REDIS_ADDR") == "" {
			t.Skip("requires a Redis-compatible ticket store")
		}
		runID := uuid.New()
		peer := fmt.Sprintf("198.18.%d.%d:49152", runID[0], runID[1])
		request := func(t *testing.T, method, path, credential, payload string, expected int, out any) *httptest.ResponseRecorder {
			t.Helper()
			return requestFrom(t, peer, method, path, credential, payload, expected, out)
		}
		const profile = "/api/auth/profile"
		const login = "/api/auth/login"
		const credentials = `{"username":"policy-mfa-qa","password":"Fixture-Policy-QA-82!"}`
		const policy = "/api/security-policy"
		const challenge = "/api/auth/login/2fa"
		const exchange = "/api/auth/oidc/exchange"
		const ticketPath = "/api/ws/ticket"

		hash, err := bcrypt.GenerateFromPassword([]byte("Fixture-Policy-QA-82!"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		var userID int
		err = owner.QueryRow(`INSERT INTO users (username, email, password_hash, role, tenant_id)
			VALUES ('policy-mfa-qa', 'policy-mfa-qa@example.test', $1, 'viewer', 1) RETURNING id`, string(hash)).Scan(&userID)
		if err != nil {
			t.Fatal(err)
		}
		key, _, err := services.CreateAPIKey(1, "fixture-admin", "policy integration", "viewer", nil)
		if err != nil {
			t.Fatal(err)
		}
		cookie := func(response *httptest.ResponseRecorder, name string) *http.Cookie {
			t.Helper()
			for _, value := range response.Result().Cookies() {
				if value.Name == name && value.Value != "" {
					return value
				}
			}
			t.Fatalf("missing %s cookie", name)
			return nil
		}
		checkMFAError := func(method, path, token, want string) {
			t.Helper()
			var body struct{ Code string }
			request(t, method, path, token, "", http.StatusForbidden, &body)
			if body.Code != want {
				t.Fatalf("%s %s returned %q, expected %q", method, path, body.Code, want)
			}
		}
		primary := request(t, http.MethodPost, login, "", credentials, http.StatusOK, nil)
		access := cookie(primary, "token").Value
		refresh := cookie(primary, "refresh_token").Value
		request(t, http.MethodGet, profile, access, "", http.StatusOK, nil)

		newTicket := func(token string) string {
			t.Helper()
			var body struct{ Ticket string }
			request(t, http.MethodPost, ticketPath, token, "", http.StatusOK, &body)
			return body.Ticket
		}
		server := httptest.NewServer(mux)
		defer server.Close()
		streamURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/notifications/stream?ticket="
		socket, _, err := websocket.DefaultDialer.Dial(streamURL+url.QueryEscape(newTicket(access)), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		_ = socket.SetReadDeadline(time.Now().Add(6 * time.Second))
		var event services.NotificationEvent
		if err := socket.ReadJSON(&event); err != nil || event.Type != "ping" {
			t.Fatalf("expected notification stream ping, got %+v (%v)", event, err)
		}
		unused := newTicket(access)

		var before models.TenantSecurityPolicy
		request(t, http.MethodGet, policy, admin, "", http.StatusOK, &before)
		t.Cleanup(func() {
			if err := repositories.UpsertSecurityPolicy(before); err != nil {
				t.Error(err)
			}
		})
		after := before
		after.MFARequired = true
		payload, err := json.Marshal(after)
		if err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPut, policy, admin, string(payload), http.StatusOK, nil)
		checkMFAError(http.MethodGet, profile, admin, "mfa_enrollment_required")
		checkMFAError(http.MethodGet, profile, access, "mfa_enrollment_required")
		checkMFAError(http.MethodPost, ticketPath, access, "mfa_enrollment_required")
		request(t, http.MethodGet, profile, otherAdmin, "", http.StatusOK, nil)
		request(t, http.MethodGet, "/api/alerts/paginated", key, "", http.StatusOK, nil)
		var legacyOrg struct {
			Required bool `json:"require_mfa"`
		}
		request(t, http.MethodGet, "/api/stte/org", key, "", http.StatusOK, &legacyOrg)
		if !legacyOrg.Required {
			t.Fatal("organization settings must reflect the canonical MFA policy")
		}
		_, response, err := websocket.DefaultDialer.Dial(streamURL+url.QueryEscape(unused), nil)
		if err == nil || response == nil || response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unused ticket survived policy change: %v (%v)", response, err)
		}
		response.Body.Close()
		if _, _, err := socket.ReadMessage(); !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
			t.Fatalf("active stream survived policy change: %v", err)
		}

		refreshed := request(t, http.MethodPost, "/api/auth/refresh", refresh, "", http.StatusOK, nil)
		refreshedAccess := cookie(refreshed, "token").Value
		checkMFAError(http.MethodGet, profile, refreshedAccess, "mfa_enrollment_required")
		var pending struct {
			Required bool `json:"mfa_setup_required"`
		}
		request(t, http.MethodPost, login, "", credentials, http.StatusOK, &pending)
		if !pending.Required {
			t.Fatal("password login must direct users to enroll")
		}
		oidcResult := func(version int64) string {
			t.Helper()
			result, err := auth.GenerateOIDCExchangeToken(userID, "policy-mfa-qa", "viewer", 1, version)
			if err != nil {
				t.Fatal(err)
			}
			code := uuid.NewString()
			if err := services.StoreOIDCToken(code, result); err != nil {
				t.Fatal(err)
			}
			return fmt.Sprintf(`{"code":%q}`, code)
		}
		pending.Required = false
		ssoPending := request(t, http.MethodPost, exchange, "", oidcResult(0), http.StatusOK, &pending)
		if !pending.Required {
			t.Fatal("first SSO login must direct users to enroll")
		}
		checkMFAError(http.MethodGet, profile, cookie(ssoPending, "token").Value, "mfa_enrollment_required")
		request(t, http.MethodGet, "/api/auth/2fa/status", refreshedAccess, "", http.StatusOK, nil)
		var setup struct{ Secret string }
		request(t, http.MethodPost, "/api/auth/2fa/setup", refreshedAccess, "", http.StatusOK, &setup)
		codes := fixtureTOTPCodes(t, setup.Secret)
		if remaining := 30 - time.Now().Unix()%30; remaining < 3 {
			time.Sleep(time.Duration(remaining) * time.Second)
		}
		step := time.Now().Unix() / 30
		enrollment := request(t, http.MethodPost, "/api/auth/2fa/verify", refreshedAccess,
			fmt.Sprintf(`{"code":%q}`, codes(step-1)), http.StatusOK, nil)
		verified := cookie(enrollment, "token").Value
		request(t, http.MethodGet, profile, refreshedAccess, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, profile, verified, "", http.StatusOK, nil)
		request(t, http.MethodDelete, "/api/auth/2fa", verified, `{"code":"000000"}`, http.StatusConflict, nil)
		strongRefresh := request(t, http.MethodPost, "/api/auth/refresh", cookie(enrollment, "refresh_token").Value, "", http.StatusOK, nil)
		request(t, http.MethodGet, profile, cookie(strongRefresh, "token").Value, "", http.StatusOK, nil)

		claims, err := auth.ParseUserToken(verified)
		if err != nil {
			t.Fatal(err)
		}
		oldProof, err := auth.GenerateJWT(userID, claims.Username, claims.Role, claims.TenantID, false, claims.SessionVersion)
		if err != nil {
			t.Fatal(err)
		}
		checkMFAError(http.MethodGet, profile, oldProof, "mfa_sign_in_required")
		request(t, http.MethodGet, "/api/auth/2fa/status", oldProof, "", http.StatusForbidden, nil)
		claims.MFAVerified = false
		claims.SessionKey = uuid.NewString()
		legacyAccess, legacyRefresh, expiry, err := auth.IssueSessionTokens(claims, true)
		if err != nil {
			t.Fatal(err)
		}
		_, err = repositories.RegisterSession(context.Background(), models.Session{
			TenantID: claims.TenantID, UserID: &claims.UserID, Username: claims.Username,
			AccountVersion: claims.SessionVersion, SessionKey: claims.SessionKey, TokenHash: legacyAccess, ExpiresAt: expiry,
		}, legacyRefresh, 10)
		if err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPost, "/api/auth/refresh", legacyRefresh, "", http.StatusUnauthorized, nil)
		var secondFactor struct {
			Required bool `json:"needs_2fa"`
		}
		request(t, http.MethodPost, login, "", credentials, http.StatusOK, &secondFactor)
		if !secondFactor.Required {
			t.Fatal("password login must challenge an enrolled user")
		}
		oidcPayload := oidcResult(claims.SessionVersion)
		secondFactor.Required = false
		sso := request(t, http.MethodPost, exchange, "", oidcPayload, http.StatusOK, &secondFactor)
		mfaCookie := cookie(sso, "mfa_challenge")
		if !secondFactor.Required || mfaCookie.Path != challenge || !mfaCookie.HttpOnly {
			t.Fatal("SSO must issue a scoped, HTTP-only authenticator challenge")
		}
		for _, value := range sso.Result().Cookies() {
			if value.Value != "" && value.Name != mfaCookie.Name {
				t.Fatalf("SSO granted %s before the authenticator check", value.Name)
			}
		}
		request(t, http.MethodPost, exchange, "", oidcPayload, http.StatusUnauthorized, nil)
		request(t, http.MethodGet, profile, mfaCookie.Value, "", http.StatusUnauthorized, nil)

		req := httptest.NewRequest(http.MethodPost, challenge, strings.NewReader(fmt.Sprintf(`{"code":%q}`, codes(step))))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(mfaCookie)
		req.RemoteAddr = peer
		complete := httptest.NewRecorder()
		mux.ServeHTTP(complete, req)
		if complete.Code != http.StatusOK {
			t.Fatalf("SSO authenticator verification failed: %d %s", complete.Code, complete.Body.String())
		}
		request(t, http.MethodGet, profile, cookie(complete, "token").Value, "", http.StatusOK, nil)
	})

	t.Run("websocket sessions and notifications are tenant-scoped", func(t *testing.T) {
		if os.Getenv("REDIS_ADDR") == "" {
			t.Skip("requires a Redis-compatible ticket store")
		}
		server := httptest.NewServer(mux)
		t.Cleanup(server.Close)
		claims, err := auth.ParseUserToken(admin)
		if err != nil {
			t.Fatal(err)
		}
		claims.SessionKey = uuid.NewString()
		access, _, expiry, err := auth.IssueSessionTokens(claims, false)
		if err != nil {
			t.Fatal(err)
		}
		_, err = repositories.RegisterSession(context.Background(), models.Session{
			TenantID: claims.TenantID, UserID: &claims.UserID, Username: claims.Username,
			AccountVersion: claims.SessionVersion, SessionKey: claims.SessionKey, TokenHash: access, ExpiresAt: expiry,
		}, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		var sessionID int
		if err := owner.QueryRow(`SELECT id FROM sessions WHERE session_key=$1`, claims.SessionKey).Scan(&sessionID); err != nil {
			t.Fatal(err)
		}

		ticket := func(credential string) string {
			t.Helper()
			var response struct{ Ticket string }
			request(t, http.MethodPost, "/api/ws/ticket", credential, "", http.StatusOK, &response)
			return response.Ticket
		}
		connect := func(path, ticket string, status int) *websocket.Conn {
			t.Helper()
			conn, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+path+"?ticket="+url.QueryEscape(ticket), nil)
			if status != http.StatusSwitchingProtocols {
				if conn != nil {
					conn.Close()
				}
				if response == nil || response.StatusCode != status {
					t.Fatalf("socket handshake got %v (%v), want %d", response, err, status)
				}
				response.Body.Close()
				return nil
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			return conn
		}
		const notifications = "/api/notifications/stream"
		const logs = "/api/agents/1/logs/stream"
		used := ticket(access)
		first := connect(notifications, used, http.StatusSwitchingProtocols)
		connect(notifications, used, http.StatusUnauthorized)
		second := connect(notifications, ticket(otherAdmin), http.StatusSwitchingProtocols)
		stream := connect(logs, ticket(access), http.StatusSwitchingProtocols)
		queued := ticket(access)
		readNotice := func(socket *websocket.Conn, kind string, id int) {
			t.Helper()
			socket.SetReadDeadline(time.Now().Add(5 * time.Second))
			var event services.NotificationEvent
			if err := socket.ReadJSON(&event); err != nil || event.Type != kind || event.ID != id {
				t.Fatalf("notification=%+v, err=%v, expected %s %d", event, err, kind, id)
			}
		}
		readNotice(first, "ping", 0)
		readNotice(second, "ping", 0)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		sub := services.RDB.Subscribe(ctx, "xcloak:ws:alerts")
		defer sub.Close()
		if _, err := sub.Receive(ctx); err != nil {
			t.Fatal(err)
		}
		deliver := func() {
			t.Helper()
			message, err := sub.ReceiveMessage(ctx)
			if err != nil {
				t.Fatal(err)
			}
			api.BroadcastRaw([]byte(message.Payload))
		}
		api.BroadcastRaw([]byte(`{"type":"alert","id":999,"message":"unscoped fixture"}`))
		persistedAlert := models.Alert{TenantID: 2, AgentID: 1, RuleName: "Tenant one", Severity: "high", Fingerprint: uuid.NewString()}
		id, err := repositories.CreateAlert(&persistedAlert)
		if err != nil || id <= 0 || persistedAlert.TenantID != 1 {
			t.Fatalf("alert should inherit the endpoint's owning tenant, got id %d, tenant %d: %v", id, persistedAlert.TenantID, err)
		}
		persistedAlert.ID = id
		services.PublishAlertBroadcast(persistedAlert)
		deliver()
		services.PublishEventBroadcast(services.NotificationEvent{TenantID: 2, ID: 202, Type: "incident"})
		deliver()
		readNotice(first, "alert", id)
		readNotice(second, "incident", 202)

		request(t, http.MethodDelete, fmt.Sprintf("/api/sessions/%d", sessionID), admin, "", http.StatusOK, nil)
		connect(notifications, queued, http.StatusUnauthorized)
		if _, err := owner.Exec(`INSERT INTO endpoint_logs (tenant_id, agent_id, log_source, log_message)
			VALUES (1, 1, 'ws_test', 'post-revocation fixture')`); err != nil {
			t.Fatal(err)
		}
		services.PublishEventBroadcast(services.NotificationEvent{TenantID: 1, ID: 203, Type: "incident"})
		deliver()
		services.PublishEventBroadcast(services.NotificationEvent{TenantID: 2, ID: 204, Type: "incident"})
		deliver()
		readNotice(second, "incident", 204)
		for _, socket := range []*websocket.Conn{first, stream} {
			socket.SetReadDeadline(time.Now().Add(5 * time.Second))
			for {
				_, payload, err := socket.ReadMessage()
				if err != nil {
					var closeError *websocket.CloseError
					if !errors.As(err, &closeError) || closeError.Code != websocket.ClosePolicyViolation {
						t.Fatalf("expected a policy close after revocation, got %v", err)
					}
					break
				}
				if socket == first || strings.Contains(string(payload), "post-revocation fixture") {
					t.Fatalf("revoked socket received a new event: %s", payload)
				}
			}
		}
	})

	t.Run("individual revocation follows rotated credentials", func(t *testing.T) {
		hash, err := bcrypt.GenerateFromPassword([]byte("Fixture-Session-49!"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		_, err = owner.Exec(`INSERT INTO users (username, email, password_hash, role, tenant_id)
			VALUES ('revoke-qa', 'revoke-qa@example.test', $1, 'viewer', 1)`, string(hash))
		if err != nil {
			t.Fatal(err)
		}
		const loginPeer = "203.0.113.75:1234"
		request := func(t *testing.T, method, path, credential, payload string, expected int, out any) *httptest.ResponseRecorder {
			t.Helper()
			return requestFrom(t, loginPeer, method, path, credential, payload, expected, out)
		}
		const login = "/api/auth/login"
		const loginBody = `{"username":"revoke-qa","password":"Fixture-Session-49!"}`
		const refresh = "/api/auth/refresh"
		const profile = "/api/auth/profile"
		getPair := func(rec *httptest.ResponseRecorder) (access, renewal string) {
			t.Helper()
			for _, cookie := range rec.Result().Cookies() {
				switch cookie.Name {
				case "token":
					access = cookie.Value
				case "refresh_token":
					renewal = cookie.Value
				}
			}
			if access == "" || renewal == "" {
				t.Fatal("expected access and refresh cookies")
			}
			return access, renewal
		}
		first, firstRefresh := getPair(request(t, http.MethodPost, login, "", loginBody, http.StatusOK, nil))
		second, secondRefresh := getPair(request(t, http.MethodPost, login, "", loginBody, http.StatusOK, nil))
		var sessionID int
		if err := owner.QueryRow(`SELECT id FROM sessions WHERE token_hash=$1`, repositories.HashToken(first)).Scan(&sessionID); err != nil {
			t.Fatal(err)
		}
		deletePath := fmt.Sprintf("/api/sessions/%d", sessionID)
		request(t, http.MethodDelete, deletePath, otherAdmin, "", http.StatusNotFound, nil)

		app.SetMaxOpenConns(2)
		t.Cleanup(func() { app.SetMaxOpenConns(1) })
		start := make(chan struct{})
		responses := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() {
				req := httptest.NewRequest(http.MethodPost, refresh, nil)
				req.RemoteAddr = loginPeer
				req.Header.Set("Authorization", "Bearer "+firstRefresh)
				rec := httptest.NewRecorder()
				<-start
				mux.ServeHTTP(rec, req)
				responses <- rec
			}()
		}
		close(start)
		success, rejected := <-responses, <-responses
		if success.Code != http.StatusOK {
			success, rejected = rejected, success
		}
		if success.Code != http.StatusOK || rejected.Code != http.StatusUnauthorized {
			t.Fatalf("concurrent refresh returned statuses %d and %d", success.Code, rejected.Code)
		}
		rotatedAccess, rotatedRefresh := getPair(success)
		var rotatedID int
		err = owner.QueryRow(`SELECT id FROM sessions WHERE token_hash=$1`, repositories.HashToken(rotatedAccess)).Scan(&rotatedID)
		if err != nil || rotatedID != sessionID {
			t.Fatalf("refresh must keep the same session row, got id %d: %v", rotatedID, err)
		}
		request(t, http.MethodGet, profile, rotatedAccess, "", http.StatusOK, nil)
		request(t, http.MethodDelete, deletePath, admin, "", http.StatusOK, nil)
		request(t, http.MethodGet, profile, first, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, profile, rotatedAccess, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, refresh, rotatedRefresh, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, profile, second, "", http.StatusOK, nil)

		secondRotated, secondRenewal := getPair(request(t, http.MethodPost, refresh, secondRefresh, "", http.StatusOK, nil))
		request(t, http.MethodPost, "/api/auth/logout", second, "", http.StatusOK, nil)
		request(t, http.MethodGet, profile, secondRotated, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, refresh, secondRenewal, "", http.StatusUnauthorized, nil)

		claims, err := auth.ParseUserToken(second)
		if err != nil {
			t.Fatal(err)
		}
		legacy, err := auth.GenerateRefreshToken(claims.UserID, claims.Username, claims.Role, claims.TenantID, claims.SessionVersion)
		if err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPost, refresh, legacy, "", http.StatusUnauthorized, nil)

		third, thirdRefresh := getPair(request(t, http.MethodPost, login, "", loginBody, http.StatusOK, nil))
		req := httptest.NewRequest(http.MethodPost, "/api/auth/refresh/logout", nil)
		req.RemoteAddr = loginPeer
		req.AddCookie(&http.Cookie{Name: "refresh_token", Value: thirdRefresh})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("logout with only the scoped refresh cookie returned %d", rec.Code)
		}
		expired := false
		for _, cookie := range rec.Result().Cookies() {
			if cookie.Name == "refresh_token" && cookie.MaxAge < 0 && cookie.Path == "/api/auth/refresh" {
				expired = true
			}
		}
		if !expired {
			t.Fatal("logout did not expire the scoped refresh cookie")
		}
		request(t, http.MethodGet, profile, third, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, refresh, thirdRefresh, "", http.StatusUnauthorized, nil)
	})

	t.Run("account changes invalidate user credentials", func(t *testing.T) {
		t.Setenv("SMTP_HOST", "")
		t.Setenv("APP_URL", "https://suite.example.test")
		const loginPeer = "203.0.113.76:1234"
		request := func(t *testing.T, method, path, credential, payload string, expected int, out any) *httptest.ResponseRecorder {
			t.Helper()
			return requestFrom(t, loginPeer, method, path, credential, payload, expected, out)
		}
		const username = "session-qa"
		const password = "Session-Fixture-48!"
		const loginBody = `{"username":"session-qa","password":"Session-Fixture-48!"}`
		const profile = "/api/auth/profile"
		const refresh = "/api/auth/refresh"
		var invitation struct {
			Link string `json:"invite_link"`
		}
		request(t, http.MethodPost, "/api/users/invite", admin, `{"username":"session-qa","email":"session-qa@example.test","role":"analyst"}`, http.StatusOK, &invitation)
		link, err := url.Parse(invitation.Link)
		if err != nil {
			t.Fatal("invitation URL malformed")
		}
		request(t, http.MethodPost, "/api/auth/reset-password", "", fmt.Sprintf(`{"token":%q,"new_password":%q}`, link.Query().Get("token"), password), http.StatusOK, nil)
		getCookies := func(response *httptest.ResponseRecorder) (access, renewal string) {
			t.Helper()
			for _, cookie := range response.Result().Cookies() {
				switch cookie.Name {
				case "token":
					access = cookie.Value
				case "refresh_token":
					renewal = cookie.Value
				}
			}
			if access == "" || renewal == "" {
				t.Fatal("expected access and refresh cookies")
			}
			return access, renewal
		}
		access, renewal := getCookies(request(t, http.MethodPost, "/api/auth/login", "", loginBody, http.StatusOK, nil))
		claims, err := auth.ParseUserToken(access)
		if err != nil || claims.SessionVersion == 0 {
			t.Fatal("password sign-in did not bind the established credential version")
		}
		userPath := fmt.Sprintf("/api/users/%d", claims.UserID)
		request(t, http.MethodGet, profile, access, "", http.StatusOK, nil)
		deadline := time.Now().Add(3 * time.Second)
		for {
			var registered bool
			err := owner.QueryRow(`SELECT EXISTS (SELECT 1 FROM sessions WHERE token_hash=$1)`,
				repositories.HashToken(access)).Scan(&registered)
			if err != nil {
				t.Fatal(err)
			}
			if registered {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("sign-in did not register an active session")
			}
			time.Sleep(20 * time.Millisecond)
		}
		sessionListed := func() bool {
			t.Helper()
			var result struct{ Sessions []models.Session }
			request(t, http.MethodGet, "/api/sessions", admin, "", http.StatusOK, &result)
			for _, session := range result.Sessions {
				if session.Username == username {
					return true
				}
			}
			return false
		}
		if !sessionListed() {
			t.Fatal("the administrator should see the authenticated session")
		}
		nextAccess, nextRenewal := getCookies(request(t, http.MethodPost, refresh, renewal, "", http.StatusOK, nil))
		if nextAccess == access || nextRenewal == renewal {
			t.Fatal("refresh returned an identical credential")
		}
		temp, err := auth.GenerateTempToken(claims.UserID, username, "analyst", 1, claims.SessionVersion)
		if err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, profile, temp, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPut, userPath+"/role", admin, `{"role":"viewer"}`, http.StatusOK, nil)
		if sessionListed() {
			t.Fatal("account change left an invalidated credential in the active sessions list")
		}
		request(t, http.MethodGet, profile, nextAccess, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, refresh, nextRenewal, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, "/api/auth/login/2fa", "", fmt.Sprintf(`{"temp_token":%q,"code":"000000"}`, temp), http.StatusUnauthorized, nil)
		access, renewal = getCookies(request(t, http.MethodPost, "/api/auth/login", "", loginBody, http.StatusOK, nil))
		var currentUser struct {
			Role string `json:"role"`
		}
		request(t, http.MethodGet, profile, access, "", http.StatusOK, &currentUser)
		if currentUser.Role != "viewer" {
			t.Fatalf("expected the new role, got %q", currentUser.Role)
		}
		request(t, http.MethodPatch, userPath+"/toggle", admin, `{"is_active":false}`, http.StatusOK, nil)
		request(t, http.MethodGet, profile, access, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPatch, userPath+"/toggle", admin, `{"is_active":true}`, http.StatusOK, nil)
		request(t, http.MethodGet, profile, access, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, refresh, renewal, "", http.StatusUnauthorized, nil)
		access, renewal = getCookies(request(t, http.MethodPost, "/api/auth/login", "", loginBody, http.StatusOK, nil))
		request(t, http.MethodDelete, userPath, admin, "", http.StatusOK, nil)
		request(t, http.MethodGet, profile, access, "", http.StatusUnauthorized, nil)
		request(t, http.MethodPost, refresh, renewal, "", http.StatusUnauthorized, nil)

		if _, err := owner.Exec(`INSERT INTO tenants (id, name, slug) VALUES (50004, 'Session Tenant QA', 'session-tenant-qa')`); err != nil {
			t.Fatal(err)
		}
		tenantAccess := token(50004, "admin", "session-tenant-admin", false)
		request(t, http.MethodGet, profile, tenantAccess, "", http.StatusOK, nil)
		if _, err := owner.Exec(`UPDATE tenants SET is_active=false WHERE id=50004`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, profile, tenantAccess, "", http.StatusUnauthorized, nil)
		if _, err := owner.Exec(`UPDATE tenants SET is_active=true WHERE id=50004`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, profile, tenantAccess, "", http.StatusUnauthorized, nil)
	})

	t.Run("account administration preserves access for the last established administrator", func(t *testing.T) {
		t.Setenv("SMTP_HOST", "")
		t.Setenv("APP_URL", "https://suite.example.test")
		_, err := owner.Exec(`
			INSERT INTO tenants (id, name, slug) VALUES (50003, 'Account Guard QA', 'account-guard-qa');
			INSERT INTO users (id, username, email, password_hash, role, tenant_id, password_reset_token, password_reset_expiry)
			VALUES (50002, 'legacy-invite-admin', 'legacy-admin@example.test', 'fixture', 'admin', 50003, 'legacy-invite', NOW() + interval '1 day');
			INSERT INTO custom_roles (tenant_id, name, permissions, created_by)
			VALUES (50003, 'user-operator-qa', ARRAY['manage_users'], 'fixture');
		`)
		if err != nil {
			t.Fatal(err)
		}
		guardAdmin := token(50003, "admin", "established-admin", false)
		guardClaims, err := auth.ParseUserToken(guardAdmin)
		if err != nil {
			t.Fatal(err)
		}
		userPath := fmt.Sprintf("/api/users/%d", guardClaims.UserID)
		rolePath, togglePath := userPath+"/role", userPath+"/toggle"
		const deceptionPath = "/api/deception/response"
		const disable = `{"is_active":false}`
		const demote = `{"role":"viewer"}`
		const deception = `{"action":"disable_user","username":"established-admin"}`
		delegated := token(50003, "user-operator-qa", "delegated-operator", false)
		request(t, http.MethodPatch, togglePath, delegated, disable, http.StatusForbidden, nil)
		request(t, http.MethodDelete, userPath, delegated, "", http.StatusForbidden, nil)
		request(t, http.MethodPatch, togglePath, otherAdmin, disable, http.StatusNotFound, nil)
		request(t, http.MethodPatch, togglePath, guardAdmin, `{}`, http.StatusBadRequest, nil)
		request(t, http.MethodPatch, togglePath, guardAdmin, `{"is_active":null}`, http.StatusBadRequest, nil)
		request(t, http.MethodPost, deceptionPath, delegated, deception, http.StatusForbidden, nil)

		var invite struct {
			Link string `json:"invite_link"`
		}
		request(t, http.MethodPost, "/api/users/invite", guardAdmin, `{"username":"pending-admin-qa","email":"pending-admin@example.test","role":"admin"}`, http.StatusOK, &invite)
		var invitedID int
		var users []models.User
		request(t, http.MethodGet, "/api/users", guardAdmin, "", http.StatusOK, &users)
		for _, user := range users {
			if user.Username == "pending-admin-qa" && user.InvitationPending {
				invitedID = user.ID
			}
		}
		if invitedID == 0 {
			t.Fatal("the directory should show the invited administrator as pending")
		}
		request(t, http.MethodPatch, togglePath, guardAdmin, disable, http.StatusConflict, nil)
		request(t, http.MethodPut, rolePath, guardAdmin, demote, http.StatusConflict, nil)
		request(t, http.MethodDelete, userPath, guardAdmin, "", http.StatusBadRequest, nil)
		request(t, http.MethodPost, deceptionPath, guardAdmin, deception, http.StatusConflict, nil)

		link, err := url.Parse(invite.Link)
		if err != nil {
			t.Fatal("invalid fixture invitation")
		}
		body := fmt.Sprintf(`{"token":%q,"new_password":"Fixture-Claim-Admin-92!"}`, link.Query().Get("token"))
		request(t, http.MethodPost, "/api/auth/reset-password", "", body, http.StatusOK, nil)
		var pending bool
		if err := owner.QueryRow(`SELECT invitation_pending FROM users WHERE id=$1`, invitedID).Scan(&pending); err != nil || pending {
			t.Fatalf("the accepted invitation should clear its pending status: %v", err)
		}

		acceptedAdmin, err := auth.GenerateJWT(invitedID, "pending-admin-qa", "admin", 50003, false, 1)
		if err != nil {
			t.Fatal(err)
		}
		app.SetMaxOpenConns(2)
		t.Cleanup(func() { app.SetMaxOpenConns(1) })
		start := make(chan struct{})
		statuses := make(chan int, 2)
		for path, credential := range map[string]string{rolePath: guardAdmin, fmt.Sprintf("/api/users/%d/role", invitedID): acceptedAdmin} {
			go func(path, credential string) {
				req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(demote))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+credential)
				rec := httptest.NewRecorder()
				<-start
				mux.ServeHTTP(rec, req)
				statuses <- rec.Code
			}(path, credential)
		}
		close(start)
		first, second := <-statuses, <-statuses
		if !((first == http.StatusOK && second == http.StatusConflict) || (second == http.StatusOK && first == http.StatusConflict)) {
			t.Fatalf("concurrent role changes returned %d and %d", first, second)
		}
		var remaining int
		if err := owner.QueryRow(`SELECT COUNT(*) FROM users WHERE id IN ($1,$2) AND role='admin' AND is_active`, guardClaims.UserID, invitedID).Scan(&remaining); err != nil || remaining != 1 {
			t.Fatalf("expected exactly one active administrator, got %d: %v", remaining, err)
		}
	})

	t.Run("log search paginates stored matches and runs saved filters", func(t *testing.T) {
		_, err := owner.Exec(`
			INSERT INTO endpoint_logs (tenant_id, agent_id, log_source, log_message, parsed_fields, collected_at)
			SELECT 1, 1, 'receipts_qa', '=fixture receipt ' || n,
			       jsonb_build_object('user','Test Operator','src_ip','192.0.2.42','severity','info','token','fixture-sensitive-value'),
			       NOW() AT TIME ZONE 'UTC' - INTERVAL '1 minute'
			FROM generate_series(1, 115) n;
			INSERT INTO endpoint_logs (tenant_id, agent_id, log_source, log_message)
			VALUES (1,2,'receipts_qa','unrelated receipt'), (2,3,'receipts_qa','foreign receipt');
			INSERT INTO iocs (tenant_id, type, indicator, severity, enabled)
			VALUES (1,'ip','192.0.2.42','medium',true), (2,'ip','192.0.2.43','high',true);`)
		if err != nil {
			t.Fatal(err)
		}
		query := `(src_ip:192.0.2.42 OR src_ip:192.0.2.43) AND NOT severity:error AND log_source:receipts_qa`
		const privateQuery = `(user:"Test Operator" OR log_message:"foreign receipt") AND NOT "ignored" AND log_source:receipts_qa`
		privateURL := "/api/logs/search?q=" + url.QueryEscape(privateQuery)
		request(t, http.MethodGet, privateURL, viewer, "", 400, nil)
		request(t, http.MethodGet, privateURL+"&metadata_only=1", analyst, "", 400, nil)
		var analystMatches services.LogSearchResult
		request(t, http.MethodGet, privateURL, analyst, "", 200, &analystMatches)
		if analystMatches.Total != 115 || len(analystMatches.Logs) != 115 ||
			!strings.Contains(analystMatches.Logs[0].LogMessage, "fixture receipt") {
			t.Fatalf("unexpected analyst raw-search total or data: %d", analystMatches.Total)
		}
		from := url.QueryEscape(time.Now().Add(-time.Hour).Format(time.RFC3339))
		root := "/api/logs/search?q=" + url.QueryEscape(query) + "&from=" + from + "&limit=100"
		var first, second services.LogSearchResult
		request(t, http.MethodGet, root, viewer, "", 200, &first)
		var lateID int64
		if err := owner.QueryRow(`
			INSERT INTO endpoint_logs (tenant_id,agent_id,log_source,log_message,parsed_fields,collected_at)
			VALUES (1,1,'receipts_qa','late receipt',jsonb_build_object('src_ip','192.0.2.42'),
			        NOW() AT TIME ZONE 'UTC'-INTERVAL '2 minutes') RETURNING id
		`).Scan(&lateID); err != nil {
			t.Fatal(err)
		}
		if lateID <= first.SnapshotID || first.SnapshotID == 0 || !first.MetadataOnly {
			t.Fatal("first page omitted its receipt boundary or metadata scope")
		}
		anchor := fmt.Sprintf("&snapshot_id=%d&to=%s", first.SnapshotID, url.QueryEscape(first.To.Format(time.RFC3339Nano)))
		request(t, http.MethodGet, root+anchor+"&page=1", viewer, "", 200, &second)
		if first.Total != 115 || len(first.Logs) != 100 || !first.HasMore ||
			second.Total != 115 || len(second.Logs) != 15 || second.HasMore ||
			first.Logs[99].ID <= second.Logs[0].ID || strings.Contains(first.Logs[0].ParsedFields, "fixture-sensitive-value") {
			t.Fatalf("unexpected search pagination: first=%d/%d more=%t second=%d/%d more=%t",
				len(first.Logs), first.Total, first.HasMore, len(second.Logs), second.Total, second.HasMore)
		}
		request(t, http.MethodGet, "/api/logs/search?q="+url.QueryEscape("(receive OR"), viewer, "", 400, nil)
		request(t, http.MethodGet, "/api/logs/search?from=bad", viewer, "", 400, nil)
		var exported []models.Log
		request(t, http.MethodGet, "/api/logs/export?format=json&q="+url.QueryEscape(query)+anchor, viewer, "", 200, &exported)
		if len(exported) != 115 || exported[0].LogMessage != services.RestrictedLogMessage ||
			strings.Contains(exported[0].ParsedFields, "fixture-sensitive-value") {

			t.Fatal("export diverged from search scope or field permissions")
		}
		var fresh services.LogSearchResult
		request(t, http.MethodGet, root, viewer, "", 200, &fresh)
		if fresh.Total != 116 {
			t.Fatalf("fresh search did not see the backfilled receipt: %d", fresh.Total)
		}
		if _, err := owner.Exec(`DELETE FROM endpoint_logs WHERE tenant_id=1 AND id=$1`, lateID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, "/api/logs/search?snapshot_id=bad", viewer, "", 400, nil)
		request(t, http.MethodGet, "/api/logs/search?severity="+url.QueryEscape("%"), viewer, "", 200, &fresh)
		if fresh.Total != 0 {
			t.Fatal("an exact severity filter acted as a wildcard")
		}
		var fields struct {
			Fields []struct{ Name string }
		}
		request(t, http.MethodGet, "/api/logs/fields", viewer, "", 200, &fields)
		for _, field := range fields.Fields {
			if field.Name == "token" || field.Name == "user" {
				t.Fatal("viewer field explorer exposed a masked field")
			}
		}
		if len(fields.Fields) < 2 {
			t.Fatal("field explorer did not measure stored parsed fields")
		}
		var matches struct {
			Matches []struct{ Type, Value, Severity string }
		}
		request(t, http.MethodPost, "/api/logs/ioc-matches", viewer,
			`{"indicators":[{"type":"ip","value":"192.0.2.42"},{"type":"ip","value":"192.0.2.43"}]}`, 200, &matches)
		if len(matches.Matches) != 1 || matches.Matches[0].Value != "192.0.2.42" {
			t.Fatal("IOC results did not isolate the tenant's active matches")
		}

		const payload = `{"name":"Search fixture","query":"\"receipt\"","time_range":"24h","filters":{"agent_id":1,"source":"receipts_qa"}}`
		request(t, http.MethodPost, "/api/logs/searches", viewer, payload, 403, nil)
		var saved services.SavedLogSearch
		request(t, http.MethodPost, "/api/logs/searches", analyst, payload, 201, &saved)
		savedPath := fmt.Sprintf("/api/logs/searches/%d", saved.ID)
		request(t, http.MethodPost, savedPath+"/run", viewer, "", 404, nil)
		request(t, http.MethodPatch, savedPath+"/visibility", analyst, `{"shared_with_viewers":true}`, 400, nil)
		request(t, http.MethodPost, savedPath+"/run", analyst, "", 200, &first)
		if first.Total != 115 {
			t.Fatalf("saved filters returned %d matches", first.Total)
		}
		privateMeta := request(t, http.MethodGet, "/api/logs/searches", viewer, "", 200, nil)
		if strings.Contains(privateMeta.Body.String(), saved.Name) {
			t.Fatal("viewer received metadata for a private saved search")
		}
		var shared services.SavedLogSearch
		request(t, http.MethodPost, "/api/logs/searches", analyst,
			`{"name":"Shared metadata fixture","query":"log_source:receipts_qa AND severity:info","shared_with_viewers":true,"time_range":"24h","filters":{"agent_id":1}}`, 201, &shared)
		sharedPath := fmt.Sprintf("/api/logs/searches/%d", shared.ID)
		request(t, http.MethodPost, sharedPath+"/run", viewer, "", 200, &first)
		if first.Total != 115 || !first.MetadataOnly || first.Logs[0].LogMessage != services.RestrictedLogMessage {
			t.Fatal("viewer did not get the saved metadata query and scoped results")
		}
		var visible []services.SavedLogSearch
		request(t, http.MethodGet, "/api/logs/searches", viewer, "", 200, &visible)
		if !slices.ContainsFunc(visible, func(search services.SavedLogSearch) bool { return search.ID == shared.ID && search.CreatedBy == "" }) {
			t.Fatal("viewer did not see the shared search or saw its private author information")
		}
		request(t, http.MethodPatch, sharedPath+"/visibility", viewer, `{"shared_with_viewers":false}`, 403, nil)
		request(t, http.MethodPatch, sharedPath+"/visibility", otherAdmin, `{"shared_with_viewers":false}`, 404, nil)
		request(t, http.MethodPatch, sharedPath+"/visibility", analyst, `{"shared_with_viewers":false}`, 200, nil)
		request(t, http.MethodPost, sharedPath+"/run", viewer, "", 404, nil)
		request(t, http.MethodPatch, sharedPath+"/visibility", analyst, `{"shared_with_viewers":true}`, 200, nil)
		request(t, http.MethodPost, sharedPath+"/run", analyst, "", 200, &first)
		if first.Total != 115 || !first.MetadataOnly || first.Logs[0].LogMessage != services.RestrictedLogMessage {
			t.Fatal("shared search had different scope for analyst and viewer")
		}
		var templates struct{ Templates []struct{ Query string } }
		request(t, http.MethodGet, "/api/logs/templates", viewer, "", 200, &templates)
		if len(templates.Templates) == 0 {
			t.Fatal("viewer has no metadata search templates")
		}
		for _, template := range templates.Templates {
			if err := services.ValidateSharedLogQuery(template.Query); err != nil {
				t.Fatalf("viewer template cannot be run safely: %v", err)
			}
		}
		var schedule services.ScheduledLogSearch
		request(t, http.MethodPost, "/api/logs/scheduled", analyst,
			`{"name":"Scheduled fixture","query":"\"receipt\"","time_range":"24h","schedule":"hourly","agent_id":1,"source":"receipts_qa"}`, 201, &schedule)
		request(t, http.MethodGet, "/api/logs/scheduled", viewer, "", 403, nil)
		path := fmt.Sprintf("/api/logs/scheduled/%d", schedule.ID)
		request(t, http.MethodPost, path+"/run", otherAdmin, "", 404, nil)
		request(t, http.MethodPost, path+"/run", analyst, "", 200, &schedule)
		if schedule.LastRunAt == nil || schedule.LastTotal == nil || *schedule.LastTotal != 115 {
			t.Fatalf("schedule did not persist measured results: %+v", schedule)
		}
		request(t, http.MethodDelete, path, analyst, "", 200, nil)
		request(t, http.MethodDelete, path, analyst, "", 404, nil)
	})

	t.Run("syslog routing is unambiguous", func(t *testing.T) {
		const root = "/api/log-sources"
		var wildcard, exact, duplicate models.LogSource
		request(t, http.MethodPost, root, admin, `{"name":"Wildcard fixture","source_type":"syslog"}`, 201, &wildcard)
		request(t, http.MethodPost, root, admin, `{"name":"Explicit fixture","source_type":"syslog","ip_address":"192.0.2.31"}`, 201, &exact)
		checkRoute := func(ip string, id int) {
			t.Helper()
			source, err := repositories.GetLogSourceByIP(context.Background(), ip)
			if err != nil || (id == 0 && source != nil) || (id != 0 && (source == nil || source.ID != id)) {
				t.Fatalf("sender %s returned an unexpected route, expected source ID %d, err=%v", ip, id, err)
			}
		}
		checkRoute("192.0.2.31", exact.ID)
		checkRoute("192.0.2.32", wildcard.ID)
		path := fmt.Sprintf("%s/%d", root, exact.ID)
		request(t, http.MethodPut, path, admin, `{"enabled":false}`, 200, nil)
		checkRoute("192.0.2.31", 0)
		request(t, http.MethodPut, path, admin, `{"enabled":true}`, 200, nil)
		request(t, http.MethodPost, root, otherAdmin, `{"name":"Other tenant fixture","source_type":"syslog","ip_address":"192.0.2.31"}`, 201, &duplicate)
		checkRoute("192.0.2.31", 0)
		request(t, http.MethodDelete, fmt.Sprintf("%s/%d", root, duplicate.ID), otherAdmin, "", 200, nil)
		checkRoute("192.0.2.31", exact.ID)
	})
	t.Run("file monitoring reviews exact observations and preserves partial scope", func(t *testing.T) {
		const root = "/var/lib/fim-review-fixture"
		const path = root + "/config"
		const otherRoot = "/var/lib/fim-scope-fixture"
		const otherPath = otherRoot + "/other"
		if _, err := owner.Exec(`INSERT INTO agent_install_tokens (token,tenant_id) VALUES ('fixture-fim-review',1)`); err != nil {
			t.Fatal(err)
		}
		var enrolled struct {
			ID    int    `json:"agent_id"`
			Token string `json:"token"`
		}
		request(t, http.MethodPost, "/api/agents/register", "",
			`{"install_token":"fixture-fim-review","machine_id":"fim-review-fixture","hostname":"fim-review","os":"Linux"}`, 200, &enrolled)
		t.Cleanup(func() { owner.Exec(`DELETE FROM agents WHERE id=$1`, enrolled.ID) })
		base := fmt.Sprintf("/api/agents/%d/fim", enrolled.ID)

		send := func(verified, excluded []string, files []models.FIMFileEntry, code int) {
			t.Helper()
			body, err := json.Marshal(models.FIMScanPayload{
				AgentID: 3, Files: files, WatchPaths: []string{root, otherRoot},
				CompletePaths: &verified, ExcludedPaths: excluded, SkipDeletion: len(verified) != 2 || len(excluded) > 0,
			})
			if err != nil {
				t.Fatal(err)
			}
			request(t, http.MethodPost, "/api/agents/fim", enrolled.Token, string(body), code, nil)
		}
		read := func() models.FIMBaselineView {
			t.Helper()
			var view models.FIMBaselineView
			request(t, http.MethodGet, base+"/baseline?view=scan", viewer, "", 200, &view)
			return view
		}
		review := func(alert models.FIMAlert, token string, status int) {
			t.Helper()
			body, err := json.Marshal(map[string]any{"file_path": alert.FilePath, "alert_id": alert.ID})
			if err != nil {
				t.Fatal(err)
			}
			request(t, http.MethodPost, base+"/baseline/accept", token, string(body), status, nil)
		}
		fixture := func(file string, char string, gid int64) models.FIMFileEntry {
			t.Helper()
			at := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
			return models.FIMFileEntry{FilePath: file, SHA256: strings.Repeat(char, 64), Mode: "-rw-r-----",
				UID: 0, GID: gid, FileSize: 32, ModTime: &at}
		}
		all := []string{root, otherRoot}
		first := fixture(path, "a", 0)
		second := fixture(otherPath, "a", 0)
		send(all, nil, []models.FIMFileEntry{first, second}, 200)
		if view := read(); len(view.Files) != 2 || len(view.Alerts) != 0 || view.Scan == nil || view.Scan.Coverage != "complete" {
			t.Fatalf("unexpected first scan: %+v", view)
		}
		movedGroup := fixture(path, "a", 4294967294)
		send([]string{root}, nil, []models.FIMFileEntry{movedGroup}, 200)
		view := read()
		if len(view.Alerts) != 1 || view.Scan.Coverage != "partial" ||
			view.Alerts[0].ChangeType != "permission_change" || view.Alerts[0].NewGID != movedGroup.GID {
			t.Fatalf("incomplete scope or group change was misreported: %+v", view)
		}
		older := view.Alerts[0]

		send([]string{root}, nil, []models.FIMFileEntry{movedGroup}, 200)
		if view := read(); len(view.Alerts) != 1 || view.Alerts[0].ID != older.ID {
			t.Fatalf("identical report emitted duplicate changes: %+v", view)
		}
		newContent := fixture(path, "b", movedGroup.GID)
		extra := fixture(root+"/new", "c", 7)
		send(all, nil, []models.FIMFileEntry{newContent, second, extra}, 200)
		view = read()
		var latest, newFile models.FIMAlert
		for _, item := range view.Alerts {
			if item.ReviewState == "pending" {
				if item.FilePath == path {
					latest = item
				} else {
					newFile = item
				}
			}
		}
		if latest.ID == 0 || newFile.ChangeType != "created" || len(view.Files) != 2 {
			t.Fatalf("newly observed changes bypassed review: %+v", view)
		}
		review(older, admin, 409)
		review(latest, viewer, 403)
		review(latest, otherAdmin, 404)
		review(latest, admin, 200)
		review(latest, admin, 409)
		var audited int
		if err := owner.QueryRow(`SELECT count(*) FROM audit_logs WHERE action='FIM_BASELINE_ACCEPTED'
			AND tenant_id=1 AND details LIKE $1`, fmt.Sprintf("Accepted FIM change %d for %%", latest.ID)).Scan(&audited); err != nil || audited != 1 {
			t.Fatalf("baseline audit count = %d, err=%v", audited, err)
		}
		view = read()
		for _, f := range view.Files {
			if f.FilePath == path && (f.SHA256 != newContent.SHA256 || f.FileSize != 32 ||
				f.FileGID != movedGroup.GID || f.ModTime == nil || !f.ModTime.Equal(*newContent.ModTime)) {
				t.Fatalf("accepted baseline lost file evidence: %+v", f)
			}
		}
		send(all, []string{path}, []models.FIMFileEntry{second, extra}, 200)
		if view := read(); view.Scan.ExcludedPaths != 1 || view.Alerts[0].ChangeType == "deleted" {
			t.Fatalf("excluded path interpreted as deleted: %+v", view)
		}
		send([]string{root}, nil, []models.FIMFileEntry{}, 200)
		view = read()
		if len(view.Alerts) == 0 || view.Alerts[0].ChangeType != "deleted" || view.Alerts[0].FilePath != path ||
			view.Alerts[0].ReviewState != "pending" {
			t.Fatalf("confirmed empty scope did not record deletion: %+v", view)
		}
		deletion := view.Alerts[0]
		send([]string{root}, nil, []models.FIMFileEntry{newContent}, 200)
		review(deletion, admin, 409)
		review(newFile, admin, 409)
		send(all, nil, []models.FIMFileEntry{newContent, newContent}, 400)

		var hashes []models.FileHash
		hashBody := fmt.Sprintf(`[{"agent_id":3,"file_path":%q,"file_name":"config","sha256_hash":%q,"md5_hash":%q,"file_size":32}]`,
			path, newContent.SHA256, strings.Repeat("a", 32))
		request(t, http.MethodPost, "/api/filehashes", enrolled.Token, hashBody, 200, nil)
		hashPath := fmt.Sprintf("/api/agents/%d/filehashes", enrolled.ID)
		request(t, http.MethodGet, hashPath, viewer, "", 200, &hashes)
		if len(hashes) != 1 || hashes[0].AgentID != enrolled.ID || hashes[0].SHA256Hash != newContent.SHA256 {
			t.Fatalf("file hash record has incorrect identity or digest: %+v", hashes)
		}
		request(t, http.MethodGet, hashPath, otherAdmin, "", 404, nil)

		taskIDs := make(map[int]string)
		for _, taskType := range []string{"fim_scan", "collect_file_hashes"} {
			var queued struct {
				ID     int    `json:"id"`
				Status string `json:"status"`
			}
			body := fmt.Sprintf(`{"agent_id":%d,"task_type":%q,"payload":{}}`, enrolled.ID, taskType)
			request(t, http.MethodPost, "/api/tasks", viewer, body, 403, nil)
			request(t, http.MethodPost, "/api/tasks", admin, body, 200, &queued)
			if queued.Status != "pending" || queued.ID == 0 {
				t.Fatalf("missing %s task receipt: %+v", taskType, queued)
			}
			taskIDs[queued.ID] = taskType
		}
		var claimed struct{ Tasks []models.AgentTask }
		request(t, http.MethodGet, fmt.Sprintf("/api/tasks/agent/%d", enrolled.ID), enrolled.Token, "", 200, &claimed)
		if len(claimed.Tasks) != 2 {
			t.Fatalf("agent claimed %d file monitoring tasks", len(claimed.Tasks))
		}
		for _, task := range claimed.Tasks {
			if taskIDs[task.ID] != task.TaskType {
				t.Fatalf("wrong task delivered to agent: %+v", task)
			}
			status, result := "completed", "1 file hash delivered"
			if task.TaskType == "fim_scan" {
				status, result = "failed", "inventory failed: partial scan saved"
			}
			request(t, http.MethodPost, "/api/tasks/result", enrolled.Token,
				fmt.Sprintf(`{"task_id":%d,"status":%q,"result":%q}`, task.ID, status, result), 200, nil)
		}
		var historyTasks []models.AgentTask
		request(t, http.MethodGet, fmt.Sprintf("/api/agents/%d/tasks", enrolled.ID), viewer, "", 200, &historyTasks)
		if !slices.ContainsFunc(historyTasks, func(task models.AgentTask) bool { return task.TaskType == "fim_scan" && task.Status == "failed" }) ||
			!slices.ContainsFunc(historyTasks, func(task models.AgentTask) bool {
				return task.TaskType == "collect_file_hashes" && task.Status == "completed"
			}) {
			t.Fatalf("file monitoring task outcomes missing: %+v", historyTasks)
		}

		// A failure recording the receipt must roll back file changes.
		if _, err := owner.Exec(`ALTER TABLE agents ADD CONSTRAINT test_fixture_reject_fim_scan
			CHECK (machine_id <> 'fim-review-fixture' OR COALESCE((fim_scan_receipt->>'files')::int,0) <> 2) NOT VALID`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { owner.Exec(`ALTER TABLE agents DROP CONSTRAINT IF EXISTS test_fixture_reject_fim_scan`) })
		history := read()
		send(all, nil, []models.FIMFileEntry{first, second}, 500)
		if view := read(); len(view.Alerts) != len(history.Alerts) || view.Scan == nil || !view.Scan.ReceivedAt.Equal(history.Scan.ReceivedAt) {
			t.Fatalf("failed receipt committed partial scan: %+v", view)
		}
	})
	t.Run("package advisory endpoints scope reads and restrict scans", func(t *testing.T) {
		if _, err := owner.Exec(`INSERT INTO agents (tenant_id, hostname, os, machine_id)
			VALUES (1,'advisory-route-fixture','Debian GNU/Linux 12 (bookworm)','advisory-route-fixture')`); err != nil {
			t.Fatal(err)
		}
		var agentID int
		if err := owner.QueryRow(`SELECT id FROM agents WHERE machine_id='advisory-route-fixture'`).Scan(&agentID); err != nil {
			t.Fatal(err)
		}
		path := fmt.Sprintf("/api/agents/%d", agentID)
		request(t, http.MethodGet, path+"/vulnerabilities?view=assessment", otherAdmin, "", 404, nil)
		request(t, http.MethodPost, path+"/vulnerability-scan", otherAdmin, "", 404, nil)
		request(t, http.MethodPost, path+"/vulnerability-scan", viewer, "", 403, nil)
		var scan models.PackageAdvisoryScan
		request(t, http.MethodPost, path+"/vulnerability-scan", admin, "", 200, &scan)
		if scan.Coverage != "no_inventory" {
			t.Fatalf("unexpected coverage without inventory: %+v", scan)
		}
		var view models.PackageAdvisoryView
		response := request(t, http.MethodGet, path+"/vulnerabilities?view=assessment", viewer, "", 200, &view)
		if response.Header().Get("Cache-Control") != "private, no-store" || view.Findings == nil ||
			view.LastAttempt == nil || view.LastAttempt.Coverage != "no_inventory" || view.LastComplete != nil {
			t.Fatalf("incorrect assessment view: %+v", view)
		}
		var legacy []models.Vulnerability
		request(t, http.MethodGet, path+"/vulnerabilities", viewer, "", 200, &legacy)
		if legacy == nil || len(legacy) != 0 {
			t.Fatalf("legacy array response changed: %+v", legacy)
		}
		if _, err := owner.Exec(`DELETE FROM agents WHERE id=$1`, agentID); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("scheduler reports use scoped evidence and truthful totals", func(t *testing.T) {
		const reportPath = "/api/ste/report"
		_, err := owner.Exec(`
			INSERT INTO ste_tasks (tenant_id,task_id,name,task_type,enabled)
			VALUES ('1','ST-REPORT-VALID','Report services','collect_services',true),
			       ('1','ST-REPORT-PAUSED','Paused report task','collect_packages',false),
			       ('2','ST-REPORT-PRIVATE','Private report schedule','collect_services',true);
			INSERT INTO ste_executions (tenant_id,execution_id,task_id,task_name,status,trigger,start_time,duration,failure_count,error_message)
			VALUES
			  ('1','EX-REPORT-DONE','ST-REPORT-VALID','Report services','completed','scheduled',(now() AT TIME ZONE 'UTC')-interval '1 hour',2400,0,NULL),
			  ('1','EX-REPORT-FAIL','ST-REPORT-VALID','Report services','failed','manual',(now() AT TIME ZONE 'UTC')-interval '2 hours',1300,2,'Fixture agent is unavailable'),
			  ('1','EX-REPORT-OPEN','ST-REPORT-VALID','Report services','running','scheduled',(now() AT TIME ZONE 'UTC')-interval '3 hours',NULL,0,NULL),
			  ('1','EX-REPORT-OLDER','ST-REPORT-VALID','Report services','completed','scheduled',(now() AT TIME ZONE 'UTC')-interval '18 days',3600,0,NULL),
			  ('1','EX-REPORT-ARCHIVE','ST-REPORT-VALID','Report services','completed','scheduled',(now() AT TIME ZONE 'UTC')-interval '110 days',4200,0,NULL),
			  ('1','EX-REPORT-FUTURE','ST-REPORT-VALID','Report services','completed','scheduled',(now() AT TIME ZONE 'UTC')+interval '1 day',5800,0,NULL),
			  ('2','EX-REPORT-PRIVATE','ST-REPORT-PRIVATE','Private report schedule','running','manual',(now() AT TIME ZONE 'UTC')-interval '1 hour',NULL,0,NULL);
			INSERT INTO ste_approvals (tenant_id,task_id,task_name,requester,status,expires_at,created_at,execution_id)
			VALUES
			  ('1','ST-REPORT-VALID','Report services','fixture','approved',(now() AT TIME ZONE 'UTC')-interval '10 hours',(now() AT TIME ZONE 'UTC')-interval '1 day','EX-REPORT-DONE'),
			  ('1','ST-REPORT-VALID','Report services','fixture','pending',(now() AT TIME ZONE 'UTC')+interval '1 day',(now() AT TIME ZONE 'UTC')-interval '1 hour',NULL),
			  ('1','ST-REPORT-VALID','Report services','fixture','pending',(now() AT TIME ZONE 'UTC')-interval '1 hour',(now() AT TIME ZONE 'UTC')-interval '2 hours',NULL),
			  ('2','ST-REPORT-PRIVATE','Private report schedule','other','rejected',(now() AT TIME ZONE 'UTC')-interval '1 hour',(now() AT TIME ZONE 'UTC')-interval '2 hours',NULL);
			INSERT INTO ste_audit (tenant_id,task_id,task_name,action,actor,details)
			VALUES ('1','ST-REPORT-VALID','Report services','approved','fixture','unexported-fixture-detail'),
			       ('2','ST-REPORT-PRIVATE','Private report schedule','changed','other','private-audit-detail');
		`)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`GRANT SELECT ON ste_executions TO xcloak_app;
				DELETE FROM ste_approvals WHERE task_id LIKE 'ST-REPORT-%';
				DELETE FROM ste_executions WHERE task_id LIKE 'ST-REPORT-%';
				DELETE FROM ste_tasks WHERE task_id LIKE 'ST-REPORT-%';
				DELETE FROM ste_audit WHERE task_id LIKE 'ST-REPORT-%' OR (action='report_generated' AND actor IN ('fixture-admin','fixture-viewer','other-admin'))`); err != nil {
				t.Error(err)
			}
		})
		type report struct {
			OK          bool
			Type        string              `json:"report_type"`
			PeriodStart *time.Time          `json:"period_start"`
			GeneratedAt time.Time           `json:"generated_at"`
			Metrics     map[string]*float64 `json:"key_metrics"`
			Rows        [][]any
			Columns     []string
			Truncated   bool
		}
		read := func(token, kind string, days int) report {
			t.Helper()
			var out report
			res := request(t, http.MethodPost, reportPath, token, fmt.Sprintf(`{"report_type":%q,"days":%d}`, kind, days), 200, &out)
			if !out.OK || out.Type != kind || out.GeneratedAt.IsZero() || out.Rows == nil || len(out.Columns) == 0 ||
				res.Header().Get("Cache-Control") != "private, no-store" || strings.Contains(res.Body.String(), "unexported-fixture-detail") {
				t.Fatalf("invalid %s report: %s", kind, res.Body.String())
			}
			if kind == "scheduled_task" {
				if out.PeriodStart != nil {
					t.Fatal("current inventory acquired date filter")
				}
			} else if out.PeriodStart == nil || !out.PeriodStart.AddDate(0, 0, days).Equal(out.GeneratedAt) {
				t.Fatalf("incorrect report period: %+v", out)
			}
			for _, row := range out.Rows {
				if len(row) != len(out.Columns) {
					t.Fatal("row and header shapes differ")
				}
			}
			if token != otherAdmin && strings.Contains(res.Body.String(), "Private report schedule") {
				t.Fatal("cross-tenant data visible")
			}
			return out
		}
		metric := func(r report, name string, want float64) {
			t.Helper()
			v := r.Metrics[name]
			if v == nil {
				t.Fatalf("%s: metric %s missing or null", r.Type, name)
			}
			if *v != want {
				t.Fatalf("%s: want %s=%v; got %v", r.Type, name, want, *v)
			}
		}
		request(t, http.MethodPost, reportPath, viewer, `{`, 400, nil)
		request(t, http.MethodPost, reportPath, viewer, `{"report_type":"unknown"}`, 422, nil)
		request(t, http.MethodPost, reportPath, viewer, `{"report_type":"execution","days":12}`, 422, nil)
		request(t, http.MethodPost, reportPath, viewer, `{"report_type":"audit","days":7}`, 403, nil)

		audit := read(admin, "audit", 7)
		metric(audit, "audit_events", 1)
		if !slices.Contains(audit.Columns, "actor") || len(audit.Rows) != 1 {
			t.Fatalf("wrong audit evidence: %+v", audit)
		}
		inventory := read(viewer, "scheduled_task", 7)
		metric(inventory, "total_tasks", 2)
		metric(inventory, "paused_tasks", 1)
		execution := read(viewer, "execution", 7)
		metric(execution, "total_executions", 3)
		metric(execution, "success_rate", 50)
		metric(read(viewer, "execution", 90), "total_executions", 4)
		failures := read(viewer, "failure", 7)
		metric(failures, "failed_agent_tasks", 2)
		if len(failures.Rows) != 1 || failures.Rows[0][5] != "Fixture agent is unavailable" {
			t.Fatalf("wrong failure details: %+v", failures)
		}
		automation := read(viewer, "automation", 7)
		metric(automation, "scheduled_executions", 2)
		metric(automation, "manual_executions", 1)
		metric(automation, "completed_timed_runtime_ms", 2400)
		approvals := read(viewer, "compliance", 7)
		metric(approvals, "pending_approvals", 1)
		metric(approvals, "expired_requests", 1)
		metric(approvals, "approved_requests", 1)
		empty := read(otherAdmin, "failure", 7)
		metric(empty, "failed_executions", 0)
		if len(empty.Rows) != 0 || empty.Truncated {
			t.Fatalf("empty result was not represented faithfully: %+v", empty)
		}
		noTerminalRuns := read(otherAdmin, "execution", 7)
		if rate, ok := noTerminalRuns.Metrics["success_rate"]; !ok || rate != nil {
			t.Fatal("empty denominator became a numeric success rate")
		}

		_, err = owner.Exec(`INSERT INTO ste_executions (tenant_id,execution_id,task_id,task_name,status,trigger,start_time)
			SELECT '1','EX-REPORT-BATCH-'||n,'ST-REPORT-VALID','Report services','completed','scheduled',
				(now() AT TIME ZONE 'UTC')-interval '2 days' FROM generate_series(1,101) n`)
		if err != nil {
			t.Fatal(err)
		}
		preview := read(viewer, "execution", 7)
		metric(preview, "total_executions", 104)
		if !preview.Truncated || len(preview.Rows) != 100 {
			t.Fatalf("preview row limit invalid: %d", len(preview.Rows))
		}

		var before, after int
		const reportsCount = `SELECT count(*) FROM ste_audit WHERE tenant_id='1' AND action='report_generated'`
		if err := owner.QueryRow(reportsCount).Scan(&before); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(`REVOKE SELECT ON ste_executions FROM xcloak_app`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPost, reportPath, viewer, `{"report_type":"execution"}`, 500, nil)
		if err := owner.QueryRow(reportsCount).Scan(&after); err != nil || after != before {
			t.Fatalf("report failure recorded a success: %d → %d (%v)", before, after, err)
		}
	})

	t.Run("scheduler reads distinguish unavailable data and measure completed runtime", func(t *testing.T) {
		_, err := owner.Exec(`INSERT INTO ste_tasks (tenant_id, task_id, name, category, task_type)
			VALUES ('1','STE-READ-FIXTURE','read health','security_operations','collect_services'),
			       ('1','STE-READ-FIXTURE','legacy duplicate','compliance','collect_services');
			INSERT INTO ste_executions (tenant_id,execution_id,task_id,task_name,status,duration)
			VALUES ('1','EX-READ-OK','STE-READ-FIXTURE','read health','completed',3600000),
			       ('1','EX-READ-BAD','STE-READ-FIXTURE','read health','failed',1200000),
			       ('1','EX-READ-PENDING','STE-READ-FIXTURE','read health','running',NULL);
			INSERT INTO ste_notifications (tenant_id,event_type,message,severity,read)
			VALUES ('1','read_fixture','read fixture','notice',FALSE)`)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`GRANT SELECT ON ste_notifications TO xcloak_app;
				DELETE FROM ste_notifications WHERE tenant_id='1' AND event_type='read_fixture';
				DELETE FROM ste_executions WHERE tenant_id='1' AND task_id='STE-READ-FIXTURE';
				DELETE FROM ste_tasks WHERE tenant_id='1' AND task_id='STE-READ-FIXTURE'`); err != nil {
				t.Error(err)
			}
		})
		var metrics struct {
			Completed  int     `json:"total_completed"`
			Failed     int     `json:"total_failed"`
			Rate       float64 `json:"success_rate"`
			Runtime    float64 `json:"completed_runtime_hours"`
			Categories []struct {
				Total int
				Rate  float64 `json:"success_rate"`
			} `json:"by_category"`
		}
		request(t, http.MethodGet, "/api/ste/analytics", viewer, "", 200, &metrics)
		if metrics.Completed != 1 || metrics.Failed != 1 || metrics.Rate != 50 || metrics.Runtime != 1 ||
			len(metrics.Categories) != 1 || metrics.Categories[0].Total != 3 || metrics.Categories[0].Rate != 50 {
			t.Fatalf("unexpected runtime or execution aggregation: %+v", metrics)
		}
		request(t, http.MethodPatch, "/api/ste/notifications/read", viewer, `{}`, 403, nil)
		if _, err := owner.Exec(`REVOKE SELECT ON ste_notifications FROM xcloak_app`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, "/api/ste/dashboard", viewer, "", 500, nil)
		request(t, http.MethodGet, "/api/ste/notifications", viewer, "", 500, nil)
		request(t, http.MethodPatch, "/api/ste/notifications/read", admin, `{}`, 500, nil)
		request(t, http.MethodGet, "/api/ste/tasks", viewer, "", 200, nil)
		if _, err := owner.Exec(`GRANT SELECT ON ste_notifications TO xcloak_app`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPatch, "/api/ste/notifications/read", admin, `{}`, 200, nil)
		var unread struct {
			Count int `json:"unread_notifications"`
		}
		request(t, http.MethodGet, "/api/ste/dashboard", viewer, "", 200, &unread)
		if unread.Count != 0 {
			t.Fatalf("notifications stayed unread: %d", unread.Count)
		}
	})

	t.Run("automation scheduler atomically dispatches defensive inventory", func(t *testing.T) {
		app.SetMaxOpenConns(4)
		t.Cleanup(func() { app.SetMaxOpenConns(1) })
		if _, err := owner.Exec(`UPDATE agents SET platform_category='linux' WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { owner.Exec(`UPDATE agents SET platform_category='other' WHERE id=1`) })
		reviewer := token(1, "admin", "fixture-scheduler-reviewer", false)
		const path = "/api/ste/tasks"
		type schedule struct {
			ID     int
			TaskID string `json:"task_id"`
		}
		create := func(name, collector, cron string, approval bool) schedule {
			t.Helper()
			var out schedule
			request(t, http.MethodPost, path, admin, fmt.Sprintf(`{"name":%q,"task_type":%q,"schedule_type":"cron","cron_expr":%q,"target_type":"single_endpoint","target_ids":"[1]","requires_approval":%t}`, name, collector, cron, approval), 201, &out)
			return out
		}
		due := func(id int) {
			t.Helper()
			if _, err := owner.Exec(`UPDATE ste_tasks SET next_run_at=(now() AT TIME ZONE 'UTC')-interval '1 minute' WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
		}
		ticks := func() {
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() { defer wg.Done(); services.RunDueSTETasks() }()
			}
			wg.Wait()
		}
		var options struct {
			Collectors []string
			CanManage  bool `json:"can_manage"`
		}
		request(t, http.MethodGet, "/api/ste/options", viewer, "", 200, &options)
		if options.CanManage || !slices.Contains(options.Collectors, "collect_services") || slices.Contains(options.Collectors, "execute_script") {
			t.Fatalf("invalid scheduler capabilities: %+v", options)
		}
		request(t, http.MethodPost, path, viewer, `{}`, 403, nil)
		request(t, http.MethodPost, path, admin, `{"name":"Invalid task","task_type":"execute_script","schedule_type":"hourly"}`, 422, nil)
		request(t, http.MethodPost, path, admin, `{"name":"Invalid cron","task_type":"collect_services","schedule_type":"cron","cron_expr":"99 * * * *"}`, 422, nil)

		request(t, http.MethodPost, path, admin, `{"name":"Cross-tenant target","task_type":"collect_services","schedule_type":"hourly","target_type":"single_endpoint","target_ids":"[3]"}`, 422, nil)

		daily := create("Daily fixture services", "collect_services", "16 2 * * *", false)
		var next time.Time
		if err := owner.QueryRow(`SELECT next_run_at FROM ste_tasks WHERE id=$1`, daily.ID).Scan(&next); err != nil || next.Hour() != 2 || next.Minute() != 16 {
			t.Fatalf("UTC cron was not applied: %v (%v)", next, err)
		}
		var listed []struct {
			ID   int
			Name string
			Next string `json:"next_run_at"`
		}
		request(t, http.MethodGet, path, viewer, "", 200, &listed)
		if !slices.ContainsFunc(listed, func(row struct {
			ID   int
			Name string
			Next string `json:"next_run_at"`
		}) bool {
			return row.ID == daily.ID && row.Name == "Daily fixture services" && row.Next != ""
		}) {
			t.Fatalf("new schedule didn't survive the optional-field projection: %+v", listed)
		}
		request(t, http.MethodGet, fmt.Sprintf("%s/%d", path, daily.ID), viewer, "", 200, nil)

		due(daily.ID)
		ticks()
		var count, linked int
		var ids string
		if err := owner.QueryRow(`SELECT count(*),COALESCE(max(agent_task_ids),'[]') FROM ste_executions WHERE task_id=$1`, daily.TaskID).Scan(&count, &ids); err != nil || count != 1 {
			t.Fatalf("expected one concurrent dispatch: count=%d (%v)", count, err)
		}
		var links []int
		if err := json.Unmarshal([]byte(ids), &links); err != nil || len(links) != 1 {
			t.Fatalf("invalid linked tasks: %s (%v)", ids, err)
		}
		linked = links[0]
		var kind string
		if err := owner.QueryRow(`SELECT task_type FROM agent_tasks WHERE id=$1 AND tenant_id=1 AND agent_id=1`, linked).Scan(&kind); err != nil || kind != "collect_services" {
			t.Fatalf("incorrect task linkage: %q (%v)", kind, err)
		}
		if _, err := owner.Exec(`UPDATE agent_tasks SET status='completed' WHERE id=$1`, linked); err != nil {
			t.Fatal(err)
		}
		var history []struct {
			Status  string
			Success int `json:"success_count"`
			Targets int `json:"target_count"`
		}
		request(t, http.MethodGet, "/api/ste/executions?task_id="+daily.TaskID, viewer, "", 200, &history)
		if len(history) != 1 || history[0].Status != "completed" || history[0].Success != 1 || history[0].Targets != 1 {
			t.Fatalf("execution outcome: %+v", history)
		}
		services.SyncAllRunningSTEExecutions()
		if err := owner.QueryRow(`SELECT success_count FROM ste_tasks WHERE id=$1`, daily.ID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("completion counted %d times: %v", count, err)
		}
		request(t, http.MethodPost, fmt.Sprintf("%s/%d/run", path, daily.ID), otherAdmin, `{}`, 404, nil)

		gated := create("Approval fixture", "collect_connections", "0 5 * * *", true)
		due(gated.ID)
		ticks()
		var approvalID int
		if err := owner.QueryRow(`SELECT count(*),min(id) FROM ste_approvals WHERE task_id=$1 AND status='pending'`, gated.TaskID).Scan(&count, &approvalID); err != nil || count != 1 {
			t.Fatalf("scheduled approval not deduplicated: %d (%v)", count, err)
		}
		if err := owner.QueryRow(`SELECT count(*) FROM ste_executions WHERE task_id=$1`, gated.TaskID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("unapproved execution dispatched: %d (%v)", count, err)
		}
		approve := fmt.Sprintf("/api/ste/approvals/%d/decide", approvalID)
		request(t, http.MethodPost, approve, reviewer, `{"decision":"approved"}`, 200, nil)
		request(t, http.MethodPost, approve, reviewer, `{"decision":"approved"}`, 409, nil)
		if err := owner.QueryRow(`SELECT count(*) FROM ste_executions WHERE task_id=$1 AND trigger='scheduled'`, gated.TaskID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("approval dispatches: %d (%v)", count, err)
		}

		atomic := create("Rollback fixture", "collect_users", "0 3 * * *", false)
		if _, err := owner.Exec(`ALTER TABLE ste_executions ADD CONSTRAINT ste_verify_rollback CHECK(task_name <> 'Rollback fixture')`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { owner.Exec(`ALTER TABLE ste_executions DROP CONSTRAINT IF EXISTS ste_verify_rollback`) })
		request(t, http.MethodPost, fmt.Sprintf("%s/%d/run", path, atomic.ID), admin, `{}`, 500, nil)
		if err := owner.QueryRow(`SELECT count(*) FROM agent_tasks WHERE task_type='collect_users' AND requested_by='fixture-admin'`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("failed execution orphaned %d agent tasks (%v)", count, err)
		}
	})

	t.Run("endpoint scheduled inventory tracks sources and accepted task results", func(t *testing.T) {
		type taskRow = models.ScheduledTaskInventoryRecord
		const upload = "/api/agents/scheduled-tasks"
		const readPath = "/api/agents/1/scheduled-tasks?view=snapshot"
		type snapshot = models.SoftwareInventorySnapshot[taskRow]
		read := func(query string) snapshot {
			t.Helper()
			var data snapshot
			res := request(t, http.MethodGet, readPath+query, viewer, "", http.StatusOK, &data)
			if res.Header().Get("Cache-Control") != "private, no-store" || data.Rows == nil {
				t.Fatalf("invalid scheduled inventory response: %+v", data)
			}
			return data
		}
		if initial := read(""); initial.Status != "awaiting_snapshot" || initial.ReceivedAt != nil {
			t.Fatalf("initial scheduled inventory: %+v", initial)
		}
		const inventory = `{"sources":[
			{"source":"cron-system","state":"collected","items":[{"name":"crontab","location":"/etc/crontab","owner":"root","schedule":"@daily","state":"configured","line":7,"command":"SECRET_FIXTURE_VALUE","agent_id":3}]},
			{"source":"cron-drop-ins","state":"collected","items":[{"name":"backup","location":"/etc/cron.d/backup","owner":"backup","schedule":"0 4 * jan-mar MON-FRI","state":"configured","line":2}]},
			{"source":"cron-spool","state":"collected","items":[]}
		]}`
		request(t, http.MethodPost, upload, viewer, inventory, http.StatusUnauthorized, nil)
		request(t, http.MethodPost, upload, "tok-bbb", inventory, http.StatusBadRequest, nil)
		request(t, http.MethodPost, upload, "tok-aaa", strings.Replace(inventory, "0 4 * jan-mar MON-FRI", "arbitrary command text", 1), http.StatusBadRequest, nil)
		var ack struct {
			Saved bool `json:"survey_saved"`
		}
		request(t, http.MethodPost, upload, "tok-aaa", inventory, http.StatusOK, &ack)
		if !ack.Saved {
			t.Fatal("survey did not receive a persisted acknowledgment")
		}
		first := read("&limit=1")
		second := read("&limit=1&page=2&snapshot=" + url.QueryEscape(first.Snapshot))
		if first.Total != 2 || first.Status != "current" || len(first.Rows) != 1 ||
			len(second.Rows) != 1 || second.Rows[0].AgentID != 1 || second.Rows[0].Line != 7 ||
			first.Rows[0].Schedule != "0 4 * jan-mar MON-FRI" {
			t.Fatalf("unexpected scheduled rows or pagination: %+v / %+v", first, second)
		}
		if match := read("&q=MON-FRI"); match.Matched != 1 || match.Rows[0].Owner != "backup" {
			t.Fatalf("search did not use actual cron metadata: %+v", match)
		}
		raw := request(t, http.MethodGet, "/api/agents/1/scheduled-tasks", viewer, "", http.StatusOK, nil).Body.String()
		if strings.Contains(raw, "SECRET_FIXTURE_VALUE") || !strings.HasPrefix(raw, "[") {
			t.Fatal("legacy array used an unprojected payload")
		}
		request(t, http.MethodGet, readPath, otherAdmin, "", http.StatusNotFound, nil)

		const partial = `{"sources":[{"source":"cron-system","state":"failed"},{"source":"cron-drop-ins","state":"collected","items":[]},{"source":"cron-spool","state":"collected","items":[]}]}`
		request(t, http.MethodPost, upload, "tok-aaa", partial, http.StatusOK, nil)
		remaining := read("")
		if remaining.Total != 1 || remaining.Rows[0].Line != 7 || remaining.Sources["cron-system"].LastSuccess == nil ||
			remaining.Sources["cron-system"].State != "failed" {
			t.Fatalf("partial survey failed to preserve prior system cron: %+v", remaining)
		}
		request(t, http.MethodGet, readPath+"&page=2&snapshot="+url.QueryEscape(first.Snapshot), viewer, "", http.StatusConflict, nil)
		request(t, http.MethodPost, upload, "tok-aaa", strings.Replace(partial,
			`"source":"cron-system","state":"failed"`, `"source":"cron-system","state":"collected","items":[]`, 1), http.StatusOK, nil)
		if empty := read(""); empty.Total != 0 || empty.Status != "current" {
			t.Fatalf("empty collection did not clear prior rows: %+v", empty)
		}
		request(t, http.MethodPost, upload, "tok-bbb", `{"sources":[{"source":"windows-scheduler","state":"collected","items":[{"name":"Daily maintenance","location":"\\Maintenance\\","state":"disabled","schedule":"Daily","line":0}]}]}`, http.StatusOK, nil)
		var windows snapshot
		request(t, http.MethodGet, "/api/agents/2/scheduled-tasks?view=snapshot", viewer, "", http.StatusOK, &windows)
		if windows.Total != 1 || windows.Rows[0].State != "disabled" {
			t.Fatalf("Windows scheduled inventory projection: %+v", windows)
		}

		var mobileID int
		if err := owner.QueryRow(`INSERT INTO agents (tenant_id,hostname,machine_id,os,platform_category)
			VALUES (1,'scheduled-inventory-mobile','scheduled-inventory-mobile','Android','android') RETURNING id`).Scan(&mobileID); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`DELETE FROM agents WHERE id=$1 AND machine_id='scheduled-inventory-mobile'`, mobileID); err != nil {
				t.Error(err)
			}
		})
		request(t, http.MethodPost, "/api/tasks", admin, fmt.Sprintf(`{"agent_id":%d,"task_type":"collect_scheduled_tasks","payload":{}}`, mobileID), http.StatusUnprocessableEntity, nil)

		for _, task := range []struct{ kind, output, status, want string }{
			{"collect_cron_jobs", "cron job inventory collected", "", "failed"},
			{"collect_scheduled_tasks", "inventory failed: scheduled-task survey saved with incomplete sources: cron-spool", "failed", "failed"},
			{"collect_scheduled_tasks", "scheduled-task inventory delivered", "completed", "completed"},
		} {
			var queued models.AgentTask
			body := fmt.Sprintf(`{"agent_id":1,"task_type":%q,"payload":{}}`, task.kind)
			request(t, http.MethodPost, "/api/tasks", viewer, body, http.StatusForbidden, nil)
			request(t, http.MethodPost, "/api/tasks", admin, body, http.StatusOK, &queued)
			t.Cleanup(func() {
				if _, err := owner.Exec(`DELETE FROM agent_tasks WHERE id=$1 AND agent_id=1`, queued.ID); err != nil {
					t.Error(err)
				}
			})
			var claim struct{ Tasks []models.AgentTask }
			request(t, http.MethodGet, "/api/tasks/agent/1", "tok-aaa", "", http.StatusOK, &claim)
			if !slices.ContainsFunc(claim.Tasks, func(row models.AgentTask) bool { return row.ID == queued.ID && row.TaskType == task.kind }) {
				t.Fatalf("endpoint did not claim %s", task.kind)
			}
			request(t, http.MethodPost, "/api/tasks/result", "tok-aaa", fmt.Sprintf(`{"task_id":%d,"result":%q,"status":%q}`, queued.ID, task.output, task.status), http.StatusOK, nil)
			var history []models.AgentTask
			request(t, http.MethodGet, "/api/agents/1/tasks", admin, "", http.StatusOK, &history)
			if !slices.ContainsFunc(history, func(row models.AgentTask) bool { return row.ID == queued.ID && row.Status == task.want }) {
				t.Fatalf("task %s did not store %q status: %+v", task.kind, task.want, history)
			}
		}
	})

	t.Run("software inventories keep authenticated receipts and source coverage", func(t *testing.T) {
		const servicesPath = "/api/agents/1/services"
		const startupPath = "/api/agents/1/startup"
		const driversPath = "/api/agents/1/drivers"
		const serviceUpload = "/api/agents/services?snapshot=complete"
		const driverUpload = "/api/agents/kernel_modules?snapshot=complete"
		const startupUpload = "/api/agents/startup"
		const view = "?view=snapshot"
		var service models.SoftwareInventorySnapshot[models.Service]
		var driver models.SoftwareInventorySnapshot[models.DriverInventoryRecord]
		var startup models.SoftwareInventorySnapshot[models.StartupInventoryRecord]
		request(t, http.MethodGet, driversPath+view, viewer, "", 200, &driver)
		if driver.Status != "awaiting_snapshot" || driver.Rows == nil {
			t.Fatalf("initial driver inventory: %+v", driver)
		}
		request(t, http.MethodPost, serviceUpload, "tok-aaa",
			`[{"service_name":"api.service","service_state":"running","display_name":"API 100%","agent_id":3},{"service_name":"batch.service","service_state":"exited"}]`, 200, nil)
		response := request(t, http.MethodGet, servicesPath+view+"&limit=1", viewer, "", 200, &service)
		if service.Total != 2 || len(service.Rows) != 1 || service.Rows[0].AgentID != 1 ||
			service.Status != "current" || response.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("unexpected service snapshot: %+v", service)
		}
		old := url.QueryEscape(service.Snapshot)
		request(t, http.MethodGet, servicesPath+view+"&limit=1&page=2&snapshot="+old, viewer, "", 200, &service)
		if len(service.Rows) != 1 || service.Rows[0].ServiceName != "api.service" {
			t.Fatalf("service page 2: %+v", service)
		}
		request(t, http.MethodGet, servicesPath+view+"&q=%25", viewer, "", 200, &service)
		if service.Matched != 1 || service.Rows[0].DisplayName != "API 100%" {
			t.Fatalf("literal search: %+v", service)
		}
		request(t, http.MethodPost, serviceUpload, "tok-aaa", `[{"service_name":"x"},{"service_name":"X"}]`, 400, nil)
		request(t, http.MethodPost, "/api/agents/services", "tok-aaa", `[]`, 200, nil)
		request(t, http.MethodGet, servicesPath+view, viewer, "", 200, &service)
		if service.Total != 2 || url.QueryEscape(service.Snapshot) != old {
			t.Fatalf("legacy or malformed upload changed inventory: %+v", service)
		}
		request(t, http.MethodPost, serviceUpload, "tok-aaa", `[]`, 200, nil)
		request(t, http.MethodGet, servicesPath+view+"&page=2&snapshot="+old, viewer, "", 409, nil)
		request(t, http.MethodGet, servicesPath+view, viewer, "", 200, &service)
		if service.Total != 0 || service.Status != "current" || service.Rows == nil {
			t.Fatalf("confirmed empty service inventory: %+v", service)
		}

		request(t, http.MethodGet, driversPath+view, otherAdmin, "", 404, nil)
		request(t, http.MethodPost, driverUpload, viewer, `[]`, 401, nil)
		request(t, http.MethodPost, "/api/agents/kernel_modules", "tok-aaa", `[{"name":"example","size":"4096","used_by":"dependent"}]`, 200, nil)
		request(t, http.MethodGet, driversPath+view, viewer, "", 200, &driver)
		if driver.Total != 1 || driver.Rows[0].SizeBytes == nil || *driver.Rows[0].SizeBytes != 4096 || driver.Rows[0].UsedBy != "dependent" {
			t.Fatalf("legacy driver telemetry: %+v", driver)
		}
		request(t, http.MethodPost, driverUpload, "tok-aaa", `[]`, 200, nil)
		request(t, http.MethodGet, driversPath+view, viewer, "", 200, &driver)
		if driver.Total != 0 || driver.Status != "current" {
			t.Fatalf("confirmed empty driver inventory: %+v", driver)
		}

		request(t, http.MethodPost, startupUpload, "tok-bbb", `{"sources":[{"source":"systemd","state":"collected","items":[]},{"source":"xdg-system","state":"collected","items":[]}]}`, 400, nil)
		request(t, http.MethodPost, startupUpload, "tok-aaa",
			`{"sources":[{"source":"systemd","state":"collected","items":[{"name":"auditd.service","state":"enabled"}]},{"source":"xdg-system","state":"collected","items":[{"name":"Desktop helper","location":"/etc/xdg/autostart/helper.desktop","state":"conditional"}]}]}`, 200, nil)
		request(t, http.MethodPost, startupUpload, "tok-aaa",
			`{"sources":[{"source":"systemd","state":"failed"},{"source":"xdg-system","state":"collected","items":[]}]}`, 200, nil)
		request(t, http.MethodGet, startupPath+view, viewer, "", 200, &startup)
		if startup.Total != 1 || startup.Rows[0].Name != "auditd.service" ||
			startup.Sources["systemd"].State != "failed" || startup.Sources["systemd"].LastSuccess == nil ||
			startup.Sources["xdg-system"].State != "collected" {
			t.Fatalf("partial startup survey: %+v", startup)
		}

		for _, task := range []struct{ kind, result, want string }{
			{"collect_startup", "unknown task type: collect_startup", "failed"},
			{"collect_drivers", "driver snapshot accepted", "completed"},
		} {
			var queued models.AgentTask
			body := fmt.Sprintf(`{"agent_id":1,"task_type":%q,"payload":{}}`, task.kind)
			request(t, http.MethodPost, "/api/tasks", viewer, body, 403, nil)
			request(t, http.MethodPost, "/api/tasks", admin, body, 200, &queued)
			var claim struct{ Tasks []models.AgentTask }
			request(t, http.MethodGet, "/api/tasks/agent/1", "tok-aaa", "", 200, &claim)
			if !slices.ContainsFunc(claim.Tasks, func(row models.AgentTask) bool { return row.ID == queued.ID && row.TaskType == task.kind }) {
				t.Fatalf("agent did not receive %s task", task.kind)
			}
			request(t, http.MethodPost, "/api/tasks/result", "tok-aaa", fmt.Sprintf(`{"task_id":%d,"result":%q}`, queued.ID, task.result), 200, nil)
			var history []models.AgentTask
			request(t, http.MethodGet, "/api/agents/1/tasks", viewer, "", 200, &history)
			if !slices.ContainsFunc(history, func(row models.AgentTask) bool { return row.ID == queued.ID && row.Status == task.want }) {
				t.Fatalf("unexpected %s task result: %+v", task.kind, history)
			}
		}
	})

	t.Run("package surveys preserve failed sources and replace successful sources", func(t *testing.T) {
		if _, err := owner.Exec(`INSERT INTO agent_install_tokens (token, tenant_id) VALUES ('fixture-package-survey-install', 2)`); err != nil {
			t.Fatal(err)
		}
		var enrolled struct {
			ID    int    `json:"agent_id"`
			Token string `json:"token"`
		}
		request(t, http.MethodPost, "/api/agents/register", "",
			`{"install_token":"fixture-package-survey-install","machine_id":"package-survey-fixture","hostname":"package-survey","os":"Linux"}`, 200, &enrolled)
		path := fmt.Sprintf("/api/agents/%d/packages", enrolled.ID)
		const upload = "/api/agents/packages"
		const surveyPath = upload + "?snapshot=by_source"
		read := func(query string) models.PackageInventorySnapshot {
			t.Helper()
			var snapshot models.PackageInventorySnapshot
			response := request(t, http.MethodGet, path+"?view=snapshot&limit=50"+query, otherAdmin, "", 200, &snapshot)
			if response.Header().Get("Cache-Control") != "private, no-store" || snapshot.Packages == nil {
				t.Fatal("package view was cached or failed to return an array")
			}
			return snapshot
		}
		if initial := read(""); initial.Status != "awaiting_snapshot" || initial.Total != 0 {
			t.Fatalf("unexpected initial package inventory: %+v", initial)
		}
		request(t, http.MethodPost, upload, enrolled.Token, `[{"package_name":"legacy-fixture","version":"1.0"}]`, 200, nil)
		if old := read(""); old.Total != 1 || old.Packages[0].Source != "" {
			t.Fatal("legacy package source should remain unknown")
		}
		post := func(data models.PackageSurvey) {
			t.Helper()
			raw, err := json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
			var ack struct {
				Saved bool `json:"survey_saved"`
			}
			request(t, http.MethodPost, surveyPath, enrolled.Token, string(raw), 200, &ack)
			if !ack.Saved {
				t.Fatal("server did not acknowledge a source survey")
			}
		}
		post(models.PackageSurvey{Sources: []models.PackageSource{
			{Source: "dpkg", State: "collected", Packages: []models.Package{{PackageName: "legacy-fixture", Version: "1.0", Architecture: "amd64"}}},
			{Source: "rpm", State: "failed"},
		}})
		if upgraded := read(""); upgraded.Total != 1 || upgraded.Packages[0].Source != "dpkg" ||
			upgraded.Sources["rpm"].State != "failed" {
			t.Fatal("partial upgrade retained a duplicate unclassified package")
		}
		packages := make([]models.Package, 0, 55)
		for i := range 55 {
			packages = append(packages, models.Package{AgentID: 1, PackageName: fmt.Sprintf("deb-fixture-%02d", i), Version: "1.0", Architecture: "amd64"})
		}
		post(models.PackageSurvey{Sources: []models.PackageSource{
			{Source: "rpm", State: "collected", Packages: []models.Package{{PackageName: "rpm-retained-fixture", Version: "2.0-1", Architecture: "x86_64"}}},
			{Source: "dpkg", State: "collected", Packages: packages},
			{Source: "pip", State: "unavailable"}, {Source: "snap", State: "unavailable"},
			{Source: "flatpak", State: "unavailable"}, {Source: "pacman", State: "unavailable"},
		}})
		first := read("")
		if first.Total != 56 || first.Matched != 56 || len(first.Packages) != 50 || first.Status != "current" ||
			first.ReceivedAt == nil || first.Sources["rpm"].LastSuccess == nil || first.Sources["pip"].State != "unavailable" {
			t.Fatalf("incorrect first package snapshot: %d/%d/%s", first.Total, len(first.Packages), first.Status)
		}
		pageTwo := read("&page=2&snapshot=" + url.QueryEscape(first.Snapshot))
		if len(pageTwo.Packages) != 6 || pageTwo.Page != 2 {
			t.Fatal("package pagination missed rows")
		}
		rpm := read("&q=x86_64")
		if rpm.Matched != 1 || len(rpm.Packages) != 1 || rpm.Packages[0].Source != "rpm" || rpm.Packages[0].AgentID != enrolled.ID ||
			!rpm.Packages[0].CollectedAt.Equal(*first.ReceivedAt) {
			t.Fatalf("missing or inaccurate source and architecture: %+v", rpm.Packages)
		}
		request(t, http.MethodGet, path+"?view=snapshot", admin, "", 404, nil)
		request(t, http.MethodPost, surveyPath, enrolled.Token, `{"sources":[{"source":"dpkg","state":"collected"}]}`, 400, nil)
		request(t, http.MethodPost, surveyPath, enrolled.Token, `{"sources":[{"source":"rpm","state":"failed","packages":[{"package_name":"invalid-new-package"}]}]}`, 400, nil)
		if preserved := read(""); preserved.Snapshot != first.Snapshot || preserved.Total != 56 {
			t.Fatal("invalid source survey changed the prior snapshot")
		}
		post(models.PackageSurvey{Sources: []models.PackageSource{
			{Source: "dpkg", State: "collected", Packages: []models.Package{}},
			{Source: "rpm", State: "failed"},
		}})
		second := read("")
		if second.Total != 1 || second.Packages[0].ID != rpm.Packages[0].ID || second.Sources["rpm"].State != "failed" ||
			second.Sources["rpm"].LastSuccess == nil || !second.Sources["rpm"].LastSuccess.Equal(*first.Sources["rpm"].LastSuccess) ||
			second.Sources["dpkg"].LastSuccess == nil || !second.Sources["dpkg"].LastSuccess.After(*first.Sources["dpkg"].LastSuccess) {
			t.Fatalf("partial survey discarded a failed source or retained an empty successful source: %+v", second)
		}
		request(t, http.MethodGet, path+"?view=snapshot&limit=50&page=2&snapshot="+url.QueryEscape(first.Snapshot), otherAdmin, "", 409, nil)
		post(models.PackageSurvey{Sources: []models.PackageSource{{Source: "rpm", State: "collected", Packages: []models.Package{}}}})
		if empty := read(""); empty.Total != 0 || empty.Status != "current" || empty.ReceivedAt == nil {
			t.Fatal("confirmed empty inventory lost its receipt")
		}
		var legacy []models.Package
		request(t, http.MethodGet, path, otherAdmin, "", 200, &legacy)
		if legacy == nil || len(legacy) != 0 {
			t.Fatal("legacy package listing changed its response shape")
		}
	})

	t.Run("desktop process snapshots are searchable scoped and role safe", func(t *testing.T) {
		if _, err := owner.Exec(`INSERT INTO agent_install_tokens (token, tenant_id) VALUES ('fixture-process-snapshot-install', 2)`); err != nil {
			t.Fatal(err)
		}
		var enrolled struct {
			ID    int    `json:"agent_id"`
			Token string `json:"token"`
		}
		request(t, http.MethodPost, "/api/agents/register", "",
			`{"install_token":"fixture-process-snapshot-install","machine_id":"process-snapshot-fixture","hostname":"process-snapshot","os":"Linux"}`, 200, &enrolled)
		const upload = "/api/agents/processes"
		path := fmt.Sprintf("/api/agents/%d/processes", enrolled.ID)
		const view = "?view=snapshot&limit=50"
		var initial models.ProcessInventorySnapshot
		request(t, http.MethodGet, path+view, otherAdmin, "", 200, &initial)
		if initial.Status != "awaiting_snapshot" || initial.Total != 0 || initial.ReceivedAt != nil {
			t.Fatalf("uncollected process inventory was shown as available: %+v", initial)
		}
		const fixture = `{"agent_id":1,"pid":41,"ppid":1,"process_name":"private-process-fixture","username":"private-owner-fixture","cmdline":"private-argument-fixture\u0000suffix","exe_path":"/bin/private-path-fixture","cpu_percent":"0","mem_percent":""}`
		var payload []json.RawMessage
		payload = append(payload, []byte(fixture))
		for pid := 100; pid < 151; pid++ {
			payload = append(payload, []byte(fmt.Sprintf(`{"pid":%d,"ppid":1,"process_name":"inventory-%d"}`, pid, pid)))
		}
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPost, upload, enrolled.Token, string(data), 200, nil)
		request(t, http.MethodPost, upload, enrolled.Token, "["+fixture+","+fixture+"]", 400, nil)
		request(t, http.MethodPost, upload, enrolled.Token, "[]", 200, nil)
		var first, second, search models.ProcessInventorySnapshot
		request(t, http.MethodGet, path+view, otherAdmin, "", 200, &first)
		if first.Status != "current" || first.ReceivedAt == nil || first.Total != 52 || first.Matched != 52 || len(first.Processes) != 50 {
			t.Fatalf("invalid first process page: %s/%d/%d/%d", first.Status, first.Total, first.Matched, len(first.Processes))
		}
		next := path + view + "&page=2&snapshot=" + url.QueryEscape(first.Snapshot)
		request(t, http.MethodGet, next, otherAdmin, "", 200, &second)
		if len(second.Processes) != 2 || second.Processes[1].PID != 41 || second.Processes[1].AgentID != enrolled.ID ||
			second.Processes[1].Cmdline != "private-argument-fixture␀suffix" ||
			!second.Processes[1].CollectedAt.Equal(*first.ReceivedAt) {
			t.Fatalf("process row missing or inaccurate on page two: %+v", second.Processes)
		}
		request(t, http.MethodGet, path+view+"&q=private-argument-fixture", otherAdmin, "", 200, &search)
		if search.Total != 52 || search.Matched != 1 || len(search.Processes) != 1 || search.Processes[0].PID != 41 {
			t.Fatal("analyst process search could not find a command line beyond page one")
		}
		request(t, http.MethodGet, next, admin, "", 404, nil)

		// The same-tenant viewer can find the process name, but cannot match or read its private details.
		if _, err := owner.Exec(`INSERT INTO endpoint_processes
			(agent_id,tenant_id,pid,process_name,username,cmdline,exe_path)
			VALUES (1,1,41,'private-process-fixture','private-owner-fixture','private-argument-fixture','/bin/private-path-fixture')`); err != nil {
			t.Fatal(err)
		}
		const viewerPath = "/api/agents/1/processes"
		t.Cleanup(func() {
			owner.Exec(`DELETE FROM endpoint_processes WHERE tenant_id=1 AND agent_id=1 AND process_name='private-process-fixture'`)
		})
		request(t, http.MethodGet, viewerPath+view+"&q=private-argument-fixture", viewer, "", 200, &search)
		if !search.MetadataOnly || search.Matched != 0 || len(search.Processes) != 0 {
			t.Fatal("a viewer could search the process command line")
		}
		for _, suffix := range []string{"", view + "&q=private-process-fixture"} {
			response := request(t, http.MethodGet, viewerPath+suffix, viewer, "", 200, nil)
			for _, sensitive := range []string{"private-owner-fixture", "private-argument-fixture", "private-path-fixture"} {
				if strings.Contains(response.Body.String(), sensitive) {
					t.Fatalf("viewer received private process details on %q", suffix)
				}
			}
			if !strings.Contains(response.Body.String(), "private-process-fixture") {
				t.Fatal("viewer lost permitted process metadata")
			}
		}
		if _, err := owner.Exec(`UPDATE endpoint_processes SET collected_at=(clock_timestamp()-INTERVAL '8 minutes') AT TIME ZONE 'UTC'
			WHERE agent_id=$1 AND tenant_id=2`, enrolled.ID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, path+view, otherAdmin, "", 200, &search)
		if search.Status != "stale" {
			t.Fatal("an old process snapshot was shown as current")
		}
		request(t, http.MethodPost, upload, enrolled.Token, "["+fixture+"]", 200, nil)
		request(t, http.MethodGet, next, otherAdmin, "", 409, nil)
	})

	t.Run("desktop connection snapshots distinguish empty stale and unavailable", func(t *testing.T) {
		if _, err := owner.Exec(`INSERT INTO agent_install_tokens (token, tenant_id) VALUES ('fixture-connection-snapshot-install', 2)`); err != nil {
			t.Fatal(err)
		}
		var enrolled struct {
			ID    int    `json:"agent_id"`
			Token string `json:"token"`
		}
		request(t, http.MethodPost, "/api/agents/register", "",
			`{"install_token":"fixture-connection-snapshot-install","machine_id":"connection-snapshot-fixture","hostname":"socket-snapshot","os":"Linux"}`, 200, &enrolled)
		path := fmt.Sprintf("/api/agents/%d/connections", enrolled.ID)
		const upload = "/api/agents/connections"
		read := func(status string, total, displayed int) models.ConnectionSnapshot {
			t.Helper()
			var snapshot models.ConnectionSnapshot
			response := request(t, http.MethodGet, path+"?view=snapshot", otherAdmin, "", 200, &snapshot)
			if response.Header().Get("Cache-Control") != "private, no-store" || snapshot.Status != status ||
				snapshot.Total != total || snapshot.Connections == nil || len(snapshot.Connections) != displayed {
				t.Fatalf("snapshot status=%s total=%d displayed=%d, want %s/%d/%d",
					snapshot.Status, snapshot.Total, len(snapshot.Connections), status, total, displayed)
			}
			return snapshot
		}
		if initial := read("awaiting_snapshot", 0, 0); initial.ReceivedAt != nil {
			t.Fatal("an endpoint without snapshots has a receipt time")
		}
		request(t, http.MethodGet, path+"?view=snapshot", admin, "", 404, nil)
		const valid = `[{"agent_id":1,"protocol":"tcp6","local_address":"[::1]:40200","remote_address":"[::1]:0","state":"LISTEN","pid":34,"process_name":"socket-fixture","process_path":"/usr/bin/socket-fixture"}]`
		request(t, http.MethodPost, upload, enrolled.Token, valid, 200, nil)
		first := read("current", 1, 1)
		if first.ReceivedAt == nil || first.Connections[0].AgentID != enrolled.ID ||
			first.Connections[0].CollectedAt.Sub(*first.ReceivedAt) != 0 ||
			first.Connections[0].PID == nil || *first.Connections[0].PID != 34 ||
			first.Connections[0].ProcessPath != "/usr/bin/socket-fixture" {
			t.Fatalf("connection details did not come from the authenticated snapshot: %+v", first)
		}

		for _, empty := range []string{"null", "[]"} {
			request(t, http.MethodPost, upload, enrolled.Token, empty, 200, nil)
		}
		request(t, http.MethodPost, upload+"?snapshot=complete", enrolled.Token, "null", 400, nil)
		request(t, http.MethodPost, upload+"?snapshot=complete", enrolled.Token, "[] {}", 400, nil)
		request(t, http.MethodPost, upload, enrolled.Token, `[null]`, 400, nil)
		if _, err := owner.Exec(`ALTER TABLE endpoint_connections ADD CONSTRAINT fixture_reject_connection_snapshot
			CHECK (process_name <> 'fixture-reject-connection')`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := owner.Exec(`ALTER TABLE endpoint_connections DROP CONSTRAINT fixture_reject_connection_snapshot`); err != nil {
				t.Error(err)
			}
		})
		request(t, http.MethodPost, upload, enrolled.Token,
			strings.Replace(valid, `"process_name":"socket-fixture"`, `"process_name":"fixture-reject-connection"`, 1), 500, nil)
		if preserved := read("current", 1, 1); !preserved.ReceivedAt.Equal(*first.ReceivedAt) ||
			preserved.Connections[0].ID != first.Connections[0].ID {
			t.Fatalf("a failed or legacy empty upload replaced the snapshot: %+v", preserved)
		}

		if _, err := owner.Exec(`UPDATE agents SET connection_snapshot_at=clock_timestamp()-INTERVAL '7 minutes'
			WHERE id=$1 AND tenant_id=2`, enrolled.ID); err != nil {
			t.Fatal(err)
		}
		if recentLegacy := read("current", 1, 1); !recentLegacy.ReceivedAt.Equal(*first.ReceivedAt) {
			t.Fatal("a legacy writer's newer socket rows were hidden by an older receipt")
		}
		if _, err := owner.Exec(`UPDATE endpoint_connections SET collected_at=(clock_timestamp()-INTERVAL '7 minutes') AT TIME ZONE 'UTC'
			WHERE tenant_id=2 AND agent_id=$1`, enrolled.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(`INSERT INTO endpoint_connections
			(tenant_id, agent_id, protocol, local_address, remote_address, state, collected_at)
			SELECT 2,$1,'tcp','192.0.2.30:' || (40000 + n)::text,'192.0.2.31:443','ESTABLISHED',
			       (clock_timestamp()-INTERVAL '7 minutes') AT TIME ZONE 'UTC'
			FROM generate_series(1, 204) n`, enrolled.ID); err != nil {
			t.Fatal(err)
		}
		read("stale", 205, 200)
		var legacy []models.Connection
		request(t, http.MethodGet, path, otherAdmin, "", 200, &legacy)
		if len(legacy) != 200 {
			t.Fatalf("legacy results = %d, want 200", len(legacy))
		}
		const paged = "?view=snapshot&limit=50"
		var pageOne, pageTwo, searched models.ConnectionSnapshot
		request(t, http.MethodGet, path+paged, otherAdmin, "", 200, &pageOne)
		if pageOne.Snapshot == "" || pageOne.Page != 1 || pageOne.Limit != 50 || pageOne.Total != 205 ||
			pageOne.Matched != 205 || len(pageOne.Connections) != 50 {
			t.Fatalf("first page returned incorrect metadata: %d/%d/%d", pageOne.Page, pageOne.Total, pageOne.Matched)
		}
		pageTwoPath := path + paged + "&page=2&snapshot=" + url.QueryEscape(pageOne.Snapshot)
		request(t, http.MethodGet, pageTwoPath, otherAdmin, "", 200, &pageTwo)
		if pageTwo.Snapshot != pageOne.Snapshot || pageTwo.Page != 2 || len(pageTwo.Connections) != 50 ||
			pageOne.Connections[49].ID <= pageTwo.Connections[0].ID {
			t.Fatal("second page overlaps the first or has a different snapshot")
		}
		request(t, http.MethodGet, path+paged+"&q=SOCKET-FIXTURE", otherAdmin, "", 200, &searched)
		if searched.Total != 205 || searched.Matched != 1 || len(searched.Connections) != 1 ||
			searched.Connections[0].ID != first.Connections[0].ID ||
			searched.Connections[0].ID >= pageTwo.Connections[49].ID {
			t.Fatal("server search missed the older process outside the first pages")
		}
		if _, err := owner.Exec(`UPDATE endpoint_connections SET process_name=CASE
			WHEN local_address='192.0.2.30:40001' THEN 'literal_%_fixture' ELSE 'literalABCfixture' END
			WHERE tenant_id=2 AND agent_id=$1 AND local_address IN ('192.0.2.30:40001','192.0.2.30:40002')`, enrolled.ID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, path+paged+"&q="+url.QueryEscape("_%_"), otherAdmin, "", 200, &searched)
		if searched.Matched != 1 || len(searched.Connections) != 1 || searched.Connections[0].ProcessName != "literal_%_fixture" {
			t.Fatal("search characters were interpreted as wildcards")
		}
		request(t, http.MethodGet, path+paged+"&page=2", otherAdmin, "", 400, nil)
		request(t, http.MethodGet, path+"?view=snapshot&limit=201", otherAdmin, "", 400, nil)
		request(t, http.MethodGet, path+paged+"&q="+strings.Repeat("a", 129), otherAdmin, "", 400, nil)
		request(t, http.MethodGet, path+paged+"&q=%00", otherAdmin, "", 400, nil)
		request(t, http.MethodGet, pageTwoPath, admin, "", 404, nil)
		var ack struct {
			SnapshotSaved bool `json:"snapshot_saved"`
		}
		request(t, http.MethodPost, upload+"?snapshot=complete", enrolled.Token, "[]", 200, &ack)
		if empty := read("current", 0, 0); !ack.SnapshotSaved || empty.ReceivedAt == nil || !empty.ReceivedAt.After(*first.ReceivedAt) {
			t.Fatal("a confirmed empty upload did not replace the snapshot and record a fresh receipt")
		}
		var conflict struct{ Code string }
		request(t, http.MethodGet, pageTwoPath, otherAdmin, "", 409, &conflict)
		if conflict.Code != "connection_snapshot_changed" {
			t.Fatalf("old page token was not invalidated: %+v", conflict)
		}
	})

	t.Run("desktop collector reports are scoped and age independently of connectivity", func(t *testing.T) {
		const installToken = "fixture-collector-health-install"
		if _, err := owner.Exec(`INSERT INTO agent_install_tokens (token, tenant_id) VALUES ($1, 2)`, installToken); err != nil {
			t.Fatal(err)
		}
		var enrolled struct {
			ID    int    `json:"agent_id"`
			Token string `json:"token"`
		}
		request(t, http.MethodPost, "/api/agents/register", "",
			`{"install_token":"fixture-collector-health-install","machine_id":"collector-health-fixture","hostname":"collector-health","os":"Linux"}`, 200, &enrolled)
		path := fmt.Sprintf("/api/agents/%d", enrolled.ID)
		const heartbeat = "/api/agents/heartbeat"
		body := `{"version":"health-ci","uptime_seconds":500,"collector_health":{
		  "auth_logs":{"interval_seconds":120,"state":"failed","state_age_seconds":5,"last_success_age_seconds":60,"failure":"upload_error","message":"private fixture error"},
		  "processes":{"interval_seconds":300,"state":"succeeded","state_age_seconds":10,"last_success_age_seconds":10},
		  "packages":{"interval_seconds":21600,"state":"running","state_age_seconds":130},
		  "users":{"interval_seconds":1800,"state":"succeeded","state_age_seconds":0},
		  "custom_fixture":{"interval_seconds":300,"state":"succeeded","state_age_seconds":0,"last_success_age_seconds":0}
		}}`
		request(t, http.MethodPost, heartbeat, enrolled.Token, body, 200, nil)
		var agent models.Agent
		response := request(t, http.MethodGet, path, otherAdmin, "", 200, &agent)
		if response.Header().Get("Cache-Control") != "private, no-store" || agent.HeartbeatState != "current" ||
			len(agent.CollectorHealth) != 3 || agent.CollectorHealth["packages"].Status != "overdue" ||
			agent.CollectorHealth["processes"].Status != "succeeded" {
			t.Fatalf("incorrect private health snapshot: %+v", agent.CollectorHealth)
		}
		auth := agent.CollectorHealth["auth_logs"]
		if auth.Status != "failed" || auth.Failure != "upload_error" || auth.LastSuccessAt == nil ||
			agent.LastSeen.Sub(*auth.LastSuccessAt) != time.Minute || strings.Contains(response.Body.String(), "private fixture error") {
			t.Fatalf("delivery failure not reported safely: %+v", auth)
		}
		request(t, http.MethodGet, path, admin, "", 404, nil)
		fleet := request(t, http.MethodGet, "/api/agents", otherAdmin, "", 200, nil)
		if strings.Contains(fleet.Body.String(), "collector_health") {
			t.Fatal("fleet listing includes details-only collector reports")
		}
		if _, err := owner.Exec(`UPDATE agents SET last_seen=clock_timestamp() AT TIME ZONE 'UTC' - INTERVAL '3 minutes'
			WHERE id=$1 AND tenant_id=2`, enrolled.ID); err != nil {
			t.Fatal(err)
		}
		agent = models.Agent{}
		request(t, http.MethodGet, path, otherAdmin, "", 200, &agent)
		if got := agent.CollectorHealth["processes"]; got.Status != "stale" || got.LastSuccessAt == nil {
			t.Fatalf("stale collector showed as current: %+v", got)
		}
		request(t, http.MethodPost, heartbeat, enrolled.Token, `{"version":"older-agent","collector_health":[]}`, 200, nil)
		agent = models.Agent{}
		request(t, http.MethodGet, path, otherAdmin, "", 200, &agent)
		if agent.Version != "older-agent" || agent.HeartbeatState != "current" || len(agent.CollectorHealth) != 0 {
			t.Fatal("unsupported collector metadata affected heartbeat liveness or retained stale diagnostics")
		}
		request(t, http.MethodPost, heartbeat, enrolled.Token,
			`{"version":"`+strings.Repeat("x", 65536)+`"}`, http.StatusRequestEntityTooLarge, nil)
	})

	t.Run("endpoint credentials can be replaced and resumed", func(t *testing.T) {
		const register = "/api/agents/register"
		const identity = "/api/agents/me"
		const heartbeat = "/api/agents/heartbeat"
		const installToken = "fixture-managed-desktop-install"
		if _, err := owner.Exec(`INSERT INTO agent_install_tokens (token, tenant_id)
			VALUES ($1, 2), ('fixture-paused-desktop-install', 3)`, installToken); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPost, register, "", `{"install_token":"fixture-paused-desktop-install","machine_id":"paused-run","hostname":"paused-run","os":"Linux"}`, 401, nil)
		payload := fmt.Sprintf(`{"install_token":%q,"machine_id":"desktop-rotation-fixture","hostname":"desktop-rotation","os":"Linux"}`, installToken)
		var enrolled struct {
			ID    int    `json:"agent_id"`
			Token string `json:"token"`
		}
		response := request(t, http.MethodPost, register, "", payload, 200, &enrolled)
		if enrolled.ID <= 0 || len(enrolled.Token) != 64 || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("enrollment did not return an uncached identity and credential")
		}
		request(t, http.MethodPost, register, "", payload, 401, nil)
		verifyIdentity := func(credential string) {
			t.Helper()
			var self struct {
				ID      int    `json:"agent_id"`
				Machine string `json:"machine_id"`
			}
			request(t, http.MethodGet, identity, credential, "", 200, &self)
			if self.ID != enrolled.ID || self.Machine != "desktop-rotation-fixture" {
				t.Fatal("resume returned a different endpoint identity")
			}
		}
		verifyIdentity(enrolled.Token)
		request(t, http.MethodPost, heartbeat, enrolled.Token, `{"version":"rotation-ci"}`, 200, nil)

		agentPath := fmt.Sprintf("/api/agents/%d", enrolled.ID)
		rotate := agentPath + "/rotate-token"
		request(t, http.MethodPost, rotate, viewer, "", 403, nil)
		request(t, http.MethodPost, rotate, admin, "", 404, nil)
		request(t, http.MethodPost, "/api/agents/0/rotate-token", otherAdmin, "", 400, nil)
		var replacement struct {
			ID        int       `json:"agent_id"`
			Token     string    `json:"new_token"`
			RotatedAt time.Time `json:"rotated_at"`
		}
		response = request(t, http.MethodPost, rotate, otherAdmin, "", 200, &replacement)
		if replacement.ID != enrolled.ID || len(replacement.Token) != 64 ||
			replacement.Token == enrolled.Token || replacement.RotatedAt.IsZero() ||
			response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("rotation did not return a new, uncached credential for the requested endpoint")
		}
		request(t, http.MethodGet, identity, enrolled.Token, "", 401, nil)
		request(t, http.MethodPost, heartbeat, enrolled.Token, "{}", 401, nil)
		var detail models.Agent
		response = request(t, http.MethodGet, agentPath, otherAdmin, "", 200, &detail)
		if detail.HeartbeatState != "awaiting_reconnect" || strings.Contains(response.Body.String(), replacement.Token) {
			t.Fatal("agent details leaked the credential or did not show the pending reconnect")
		}
		var fleet services.FleetHealth
		request(t, http.MethodGet, "/api/agents/fleet-health", otherAdmin, "", 200, &fleet)
		if !slices.ContainsFunc(fleet.Attention, func(endpoint services.FleetEndpoint) bool {
			return endpoint.ID == enrolled.ID && slices.Contains(endpoint.Reasons, "awaiting_reconnect")
		}) {
			t.Fatal("fleet health missed the endpoint's pending reconnect")
		}
		var inventory []models.Agent
		request(t, http.MethodGet, "/api/agents?scope=endpoints", otherAdmin, "", 200, &inventory)
		if !slices.ContainsFunc(inventory, func(record models.Agent) bool {
			return record.ID == enrolled.ID && record.HeartbeatState == "awaiting_reconnect"
		}) {
			t.Fatal("endpoint inventory missed the pending reconnect")
		}
		verifyIdentity(replacement.Token)
		request(t, http.MethodPost, heartbeat, replacement.Token, `{"version":"rotation-ci"}`, 200, nil)
		request(t, http.MethodGet, agentPath, otherAdmin, "", 200, &detail)
		if detail.HeartbeatState != "current" || detail.Version != "rotation-ci" {
			t.Fatal("replacement credential did not restore the same endpoint's heartbeat")
		}
		var auditCount int
		if err := owner.QueryRow(`SELECT count(*) FROM audit_logs
			WHERE tenant_id=2 AND action='AGENT_TOKEN_ROTATED' AND details=$1 AND username='other-admin'`,
			fmt.Sprintf("token rotated for agent #%d", enrolled.ID)).Scan(&auditCount); err != nil || auditCount != 1 {
			t.Fatalf("rotation produced %d tenant audit events: %v", auditCount, err)
		}

		var history []struct {
			Action string
			Actor  string
		}
		request(t, http.MethodGet, agentPath+"/audit-history", admin, "", 404, nil)
		request(t, http.MethodGet, agentPath+"/audit-history", otherAdmin, "", 200, &history)
		if len(history) < 2 || history[0].Action != "agent_token_rotated" || history[0].Actor != "other-admin" {
			t.Fatal("credential rotation was missing or misattributed in Agent Audit History")
		}

		var mobileAgent, mobileDevice, command int
		const mobileToken = "fixture-mobile-current-token"
		mobileDigest := sha256.Sum256([]byte(mobileToken))
		err := owner.QueryRow(`INSERT INTO agents (tenant_id, machine_id, hostname, os, token_digest)
			VALUES (2, 'mobile-rotation-fixture', 'mobile-rotation', 'Android', sha256(convert_to($1, 'UTF8'))) RETURNING id`, mobileToken).Scan(&mobileAgent)
		if err != nil {
			t.Fatal(err)
		}
		err = owner.QueryRow(`INSERT INTO mdm_devices (tenant_id, agent_id, udid, platform)
			VALUES (2, $1, 'mobile-rotation-fixture', 'android') RETURNING id`, mobileAgent).Scan(&mobileDevice)
		if err != nil {
			t.Fatal(err)
		}
		err = owner.QueryRow(`INSERT INTO mdm_commands (tenant_id, device_id, command_type, status)
			VALUES (2, $1, 'rotate_token', 'sent') RETURNING id`, mobileDevice).Scan(&command)
		if err != nil {
			t.Fatal(err)
		}

		mobilePath := fmt.Sprintf("/api/mdm/devices/%d/rotate-token", mobileDevice)
		ack := fmt.Sprintf("/api/mdm/commands/%d/acknowledge", command)
		request(t, http.MethodPost, mobilePath, replacement.Token, "{}", 403, nil)
		request(t, http.MethodPost, ack, replacement.Token, `{"success":true}`, 404, nil)
		request(t, http.MethodPost, ack, "tok-aaa", `{"success":true}`, 404, nil)
		var mobileReplacement struct {
			Token string `json:"agent_token"`
		}
		response = request(t, http.MethodPost, mobilePath, mobileToken, "{}", 200, &mobileReplacement)
		if len(mobileReplacement.Token) != 64 || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("mobile rotation omitted its uncached replacement credential")
		}
		request(t, http.MethodPost, mobilePath, mobileToken, "{}", 401, nil)
		request(t, http.MethodPost, ack, mobileToken, `{"success":true}`, 401, nil)
		if _, err := repositories.RotateAgentToken(context.Background(), mobileAgent, 2, "discarded-race-fixture", mobileDigest[:], "fixture"); !errors.Is(err, repositories.ErrAgentTokenUnchanged) {
			t.Fatalf("a concurrent stale rotation returned %v", err)
		}
		request(t, http.MethodPost, ack, mobileReplacement.Token, "{}", 400, nil)
		request(t, http.MethodPost, ack, mobileReplacement.Token, `{"success":true}`, 200, nil)
		request(t, http.MethodPost, ack, mobileReplacement.Token, `{"success":true}`, 200, nil)
		request(t, http.MethodPost, ack, mobileReplacement.Token, `{"success":false,"error_msg":"late result"}`, 404, nil)
		var status string
		if err := owner.QueryRow(`SELECT status FROM mdm_commands WHERE id=$1`, command).Scan(&status); err != nil || status != "acknowledged" {
			t.Fatalf("rotation acknowledgement status=%q: %v", status, err)
		}

		if _, err := owner.Exec(`INSERT INTO agents (tenant_id, machine_id, hostname, os, token_digest)
			VALUES (3, 'paused-credential-fixture', 'paused-credential', 'Linux', sha256(convert_to('fixture-paused-agent', 'UTF8')))`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, identity, "fixture-paused-agent", "", 401, nil)
	})
	t.Run("Splunk settings protect credentials and report the HEC result", func(t *testing.T) {
		const settings = "/api/integrations"
		const conf = settings + "/splunk"
		const deliveries = settings + "/deliveries?integration=splunk"
		const badScheme = `{"enabled":true,"config":{"url":"http://127.0.0.1:8088","token":"mock-hec"}}`
		const enabled = `{"enabled":true,"config":{"url":"https://127.0.0.1:8088","index":"tenant-two-index","token":"fixture-hec-tenant-two"}}`
		request(t, http.MethodPut, conf, otherAdmin, badScheme, 400, nil)
		request(t, http.MethodPut, conf, viewer, enabled, 403, nil)
		request(t, http.MethodPost, conf+"/test", otherAdmin, "", 409, nil)
		request(t, http.MethodPut, conf, otherAdmin, enabled, 200, nil)
		result := request(t, http.MethodGet, settings, otherAdmin, "", 200, nil)
		if strings.Contains(result.Body.String(), "fixture-hec-tenant-two") ||
			!strings.Contains(result.Body.String(), "tenant-two-index") ||
			!strings.Contains(result.Body.String(), services.SplunkTokenMask) ||
			result.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal("integration settings did not redact the stored HEC token")
		}
		result = request(t, http.MethodGet, settings, admin, "", 200, nil)
		if strings.Contains(result.Body.String(), "tenant-two-index") {
			t.Fatal("integration config leaked across tenants")
		}
		request(t, http.MethodPut, conf, otherAdmin, `{"enabled":true,"config":{"url":"https://127.0.0.1:8088","index":"renamed-index"}}`, 200, nil)
		var storedToken string
		if err := owner.QueryRow(`SELECT config->>'token' FROM integrations WHERE name='splunk' AND tenant_id=2`).Scan(&storedToken); err != nil || storedToken != "fixture-hec-tenant-two" {
			t.Fatal("saving nonsecret settings replaced the existing token")
		}
		var testResult services.SplunkDelivery
		request(t, http.MethodPost, conf+"/test", otherAdmin, "", 200, &testResult)
		if testResult.Success || testResult.Message != "HEC destination is not permitted" {
			t.Fatal("operator test reported success without an accepted HEC event")
		}
		var log []struct {
			EventType string `json:"event_type"`
			Success   bool
		}
		request(t, http.MethodGet, deliveries, otherAdmin, "", 200, &log)
		if len(log) != 1 || log[0].EventType != "test.splunk" || log[0].Success {
			t.Fatal("failed HEC test was not visible in this tenant's delivery history")
		}
		request(t, http.MethodGet, deliveries, admin, "", 200, &log)
		if len(log) != 0 {
			t.Fatal("another tenant could see the delivery result")
		}
		var count int
		if err := owner.QueryRow(`SELECT count(*) FROM audit_logs WHERE tenant_id=2 AND action='INTEGRATION_SAVE' AND username='other-admin'`).Scan(&count); err != nil || count != 2 {
			t.Fatalf("splunk settings audit count=%d (%v)", count, err)
		}
		request(t, http.MethodPut, conf, otherAdmin, `{"enabled":false}`, 200, nil)
		request(t, http.MethodPost, conf+"/test", otherAdmin, "", 409, nil)
	})
	mobileIdentity := func(name string) string {
		return fmt.Sprintf("android-v1:%x", sha256.Sum256([]byte(name)))
	}

	t.Run("Android root observations produce tenant scoped findings", func(t *testing.T) {
		const findingsPath = "/api/mdme/threats"
		var grant struct{ Token string }
		request(t, http.MethodPost, "/api/mdm/enrollment-tokens", admin,
			`{"label":"Root observation fixture","platform":"android","max_uses":1}`, 201, &grant)
		var device struct {
			ID    int    `json:"device_id"`
			Token string `json:"agent_token"`
		}
		enrollRequest(t, fmt.Sprintf(
			`{"enroll_token":%q,"device_identity":%q,"device_name":"Posture fixture Android"}`,
			grant.Token, mobileIdentity("android-root-observation")), 200, &device)
		deviceKey := fmt.Sprintf("android:%d", device.ID)
		t.Cleanup(func() {
			if _, err := owner.Exec(`
				DELETE FROM mdme_audit WHERE tenant_id='1' AND object_id IN (
					SELECT threat_id FROM mdme_threats WHERE tenant_id='1' AND device_id=$1
				);
			`, deviceKey); err != nil {
				t.Error(err)
			}
			if _, err := owner.Exec(`DELETE FROM mdme_threats WHERE tenant_id='1' AND device_id=$1`, deviceKey); err != nil {
				t.Error(err)
			}
		})

		type finding struct {
			ID     string `json:"threat_id"`
			Device string `json:"device_id"`
			Type   string `json:"threat_type"`
			Title  string
			Status string
		}
		findings := func(authToken string) []finding {
			t.Helper()
			var result struct{ Threats []finding }
			request(t, http.MethodGet, findingsPath, authToken, "", 200, &result)
			return slices.DeleteFunc(result.Threats, func(f finding) bool { return f.Device != deviceKey })
		}
		checkIn := func(payload string) {
			t.Helper()
			request(t, http.MethodPut, fmt.Sprintf("/api/mdm/devices/%d/checkin", device.ID), device.Token, payload, 200, nil)
		}

		checkIn(`{}`)
		checkIn(`{"is_rooted":false}`)
		if rows := findings(viewer); len(rows) != 0 {
			t.Fatalf("unknown or negative observations created findings: %+v", rows)
		}
		checkIn(`{"is_rooted":true}`)
		checkIn(`{"is_rooted":true}`)
		first := findings(viewer)
		if len(first) != 1 || first[0].Type != "android_root_indicator" ||
			first[0].Title != "Android root indicator reported" || first[0].Status != "open" {
			t.Fatalf("positive observations did not create one attributable finding: %+v", first)
		}
		if rows := findings(otherAdmin); len(rows) != 0 {
			t.Fatalf("another tenant saw the Android finding: %+v", rows)
		}
		request(t, http.MethodPatch, findingsPath+"/"+first[0].ID, analyst, `{"status":"resolved"}`, 200, nil)
		checkIn(`{}`)
		checkIn(`{"is_rooted":true}`)
		if rows := findings(viewer); len(rows) != 1 || rows[0].Status != "resolved" {
			t.Fatalf("missing or repeated evidence reopened a resolved finding: %+v", rows)
		}
		checkIn(`{"is_rooted":false}`)
		checkIn(`{"is_rooted":true}`)
		second := findings(viewer)
		if len(second) != 2 || second[0].ID == first[0].ID || second[0].Status != "open" {
			t.Fatalf("new episode was not recorded independently: %+v", second)
		}
		checkIn(`{"is_rooted":false}`)
		checkIn(`{"is_rooted":true}`)
		if rows := findings(viewer); len(rows) != 2 {
			t.Fatalf("a new positive observation duplicated an open finding: %+v", rows)
		}

		var visible int
		if err := app.QueryRow(`SELECT count(*) FROM mdme_threats WHERE device_id=$1`, deviceKey).Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("unscoped finding read visible=%d: %v", visible, err)
		}
		if err := app.QueryRow(`SELECT count(*) FROM mdme_audit WHERE object_id=$1`, first[0].ID).Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("unscoped audit read visible=%d: %v", visible, err)
		}
		var audit []struct {
			ID string `json:"object_id"`
		}
		request(t, http.MethodGet, "/api/mdme/audit", viewer, "", 200, &audit)
		if !slices.ContainsFunc(audit, func(entry struct {
			ID string `json:"object_id"`
		}) bool {
			return entry.ID == first[0].ID
		}) {
			t.Fatal("the Android finding resolution was missing from the tenant audit history")
		}
	})

	t.Run("extended MDM inventory reads nullable tenant records", func(t *testing.T) {
		// Production creates the legacy inventory tables at startup.
		database.DB = owner
		api.InitMDMETables()
		database.DB = app
		t.Cleanup(func() {
			if _, err := owner.Exec(`
				GRANT SELECT ON mdme_apps, mdme_devices, mdme_policies TO xcloak_app;
				DELETE FROM mdme_audit WHERE object_id IN ('shared-device','another-device','mdme-fleet-threat') AND tenant_id IN ('1','2');
				DELETE FROM mdme_remote_actions WHERE action_id = 'action-a' AND tenant_id = '1';
				DELETE FROM mdme_timeline WHERE device_id = 'shared-device' AND tenant_id = '1';
				DELETE FROM mdme_apps WHERE device_id IN ('shared-device','another-device') AND tenant_id IN ('1','2');
				DELETE FROM mdme_apps WHERE device_id = 'mdme-orphan' AND tenant_id = '1';
				DELETE FROM mdme_devices WHERE device_id IN ('mdme-policy-pass','mdme-policy-win','mdme-policy-bad') AND tenant_id = '1';
				DELETE FROM mdme_policies WHERE policy_id IN ('mdme-min-all','mdme-min-android','mdme-min-ios','mdme-min-disabled') AND tenant_id = '1';
				DELETE FROM mdme_threats WHERE threat_id = 'mdme-fleet-threat' AND tenant_id = '1';
				DELETE FROM mdme_devices WHERE device_id IN ('shared-device','another-device') AND tenant_id IN ('1','2');`); err != nil {
				t.Error(err)
			}
		})
		_, err := owner.Exec(`
			GRANT SELECT ON mdme_devices, mdme_apps, mdme_timeline, mdme_remote_actions, mdme_policies, mdme_threats TO xcloak_app;
			GRANT INSERT ON mdme_audit TO xcloak_app;
			GRANT USAGE ON SEQUENCE mdme_audit_id_seq TO xcloak_app;
			INSERT INTO mdme_devices (tenant_id,device_id,device_name,rooted,encryption_enabled,battery_level,last_checkin_at)
			VALUES ('1','shared-device','Field phone',true,NULL,NULL,'2026-12-16 10:00:00'),
			       ('1','another-device','Office phone',false,true,64,NULL),
			       ('2','shared-device','Other tenant phone',false,true,10,NULL);
			INSERT INTO mdme_apps (tenant_id,device_id,app_id,app_name)
			VALUES ('1','shared-device','app-a','Field app'),('2','shared-device','app-b','Other tenant app');
			INSERT INTO mdme_timeline (tenant_id,device_id,event_type,summary)
			VALUES ('1','shared-device','checkin','Field check-in');
			INSERT INTO mdme_remote_actions (tenant_id,device_id,action_id,action_type,initiated_by)
			VALUES ('1','shared-device','action-a','recorded-action','fixture');`)
		if err != nil {
			t.Fatal(err)
		}
		const listPath = "/api/mdme/devices"
		var devices []struct {
			Name      string     `json:"device_name"`
			Rooted    bool       `json:"rooted"`
			Encrypted *bool      `json:"encryption_enabled"`
			Battery   *int       `json:"battery_level"`
			LastSeen  *time.Time `json:"last_checkin_at"`
		}
		response := request(t, http.MethodGet, listPath+"?search=Field", viewer, "", 200, &devices)
		if len(devices) != 1 || devices[0].Name != "Field phone" || !devices[0].Rooted ||
			devices[0].Encrypted != nil || devices[0].Battery != nil ||
			devices[0].LastSeen == nil || devices[0].LastSeen.UTC().Format(time.RFC3339) != "2026-12-16T10:00:00Z" ||
			response.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("unexpected device list: %+v", devices)
		}
		request(t, http.MethodGet, listPath+"?search=Field", otherAdmin, "", 200, &devices)
		if devices == nil || len(devices) != 0 {
			t.Fatalf("another tenant could see a field device: %+v", devices)
		}
		var detail struct {
			Name string `json:"device_name"`
			Apps []struct {
				Name    string  `json:"app_name"`
				Version *string `json:"version"`
			} `json:"installed_apps"`
			Timeline []struct{ Summary string } `json:"timeline"`
			Actions  []struct{ Result *string } `json:"recent_actions"`
		}
		request(t, http.MethodGet, listPath+"/shared-device", viewer, "", 200, &detail)
		if detail.Name != "Field phone" || len(detail.Apps) != 1 || detail.Apps[0].Name != "Field app" ||
			detail.Apps[0].Version != nil || len(detail.Timeline) != 1 ||
			detail.Timeline[0].Summary != "Field check-in" || len(detail.Actions) != 1 || detail.Actions[0].Result != nil {
			t.Fatalf("unexpected device detail: %+v", detail)
		}
		request(t, http.MethodGet, listPath+"/shared-device", otherAdmin, "", 200, &detail)
		if detail.Name != "Other tenant phone" || len(detail.Apps) != 1 || detail.Apps[0].Name != "Other tenant app" {
			t.Fatalf("overlapping device ID crossed tenant scope: %+v", detail)
		}
		request(t, http.MethodGet, listPath+"/another-device", otherAdmin, "", 404, nil)

		const historyPath = "/api/mdme/remote-actions"
		request(t, http.MethodPost, historyPath, admin, `{"device_id":"shared-device","action_type":"collect_posture"}`, 410, nil)
		request(t, http.MethodPost, historyPath, viewer, `{"device_id":"shared-device","action_type":"collect_posture"}`, 410, nil)
		var history []struct {
			ID     string `json:"action_id"`
			Status string `json:"status"`
		}
		request(t, http.MethodGet, historyPath+"?device_id=shared-device", viewer, "", 200, &history)
		if len(history) != 1 || history[0].ID != "action-a" || history[0].Status != "pending" {
			t.Fatalf("legacy submissions altered stored action history: %+v", history)
		}
		request(t, http.MethodGet, historyPath, otherAdmin, "", 200, &history)
		if history == nil || len(history) != 0 {
			t.Fatalf("another tenant could see action history: %+v", history)
		}

		t.Run("application groups are paged after server filters", func(t *testing.T) {
			_, err := owner.Exec(`
				INSERT INTO mdme_apps (tenant_id,device_id,app_id,app_name,bundle_id,status,size_mb,installed_at)
				VALUES ('1','shared-device','app-c','Known approved','com.example.known','approved',10,'2026-12-16 10:00:00'),
				       ('1','another-device','app-d','Known approved','com.example.known','approved',15,'2026-12-16 11:00:00'),
				       ('1','another-device','app-e','Known approved','com.example.known','approved',20,'2026-12-16 12:00:00'),
				       ('1','shared-device','app-f','Known risky','com.example.known','risky',NULL,NULL),
				       ('1','shared-device','app-g','Rare blocked','com.example.rare','blocked',NULL,NULL),
				       ('2','shared-device','app-h','Other risk','com.example.other','risky',1,NULL)`)
			if err != nil {
				t.Fatal(err)
			}
			const appsPath = "/api/mdme/apps"
			type appPage struct {
				Total   int
				Summary struct{ Approved, Blocked, Risky int }
				Apps    []struct {
					Name          string     `json:"app_name"`
					Package       *string    `json:"bundle_id"`
					Devices       int        `json:"device_count"`
					Size          *float64   `json:"total_size_mb"`
					LastInstalled *time.Time `json:"last_installed_at"`
					LastSeen      *time.Time `json:"last_seen"`
				}
			}
			var result appPage
			res := request(t, http.MethodGet, appsPath+"?limit=1", viewer, "", 200, &result)
			if result.Total != 4 || len(result.Apps) != 1 || result.Apps[0].Name != "Known approved" ||
				result.Apps[0].Devices != 2 || result.Apps[0].Size == nil || *result.Apps[0].Size != 30 ||
				result.Apps[0].LastInstalled == nil || result.Apps[0].LastInstalled.UTC().Format(time.RFC3339) != "2026-12-16T12:00:00Z" ||
				result.Apps[0].LastSeen == nil || !result.Apps[0].LastSeen.Equal(*result.Apps[0].LastInstalled) ||
				res.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatalf("incorrect first application page: %+v", result)
			}
			request(t, http.MethodGet, appsPath+"?limit=1&page=2", viewer, "", 200, &result)
			if len(result.Apps) != 1 || result.Apps[0].Name != "Field app" || result.Apps[0].Package != nil {
				t.Fatalf("nullable app missing from second page: %+v", result)
			}
			request(t, http.MethodGet, appsPath+"?limit=1&status=blocked&search=COM.EXAMPLE.RARE", viewer, "", 200, &result)
			if result.Total != 1 || len(result.Apps) != 1 || result.Apps[0].Name != "Rare blocked" ||
				result.Apps[0].Size != nil || result.Summary.Approved != 1 || result.Summary.Blocked != 1 || result.Summary.Risky != 1 {
				t.Fatalf("incorrect filtered page or tenant summary: %+v", result)
			}
			request(t, http.MethodGet, appsPath+"?search=COM.EXAMPLE.RARE", otherAdmin, "", 200, &result)
			if result.Total != 0 || result.Apps == nil || len(result.Apps) != 0 || result.Summary.Risky != 1 {
				t.Fatalf("other tenant received a matching app or wrong summary: %+v", result)
			}
			request(t, http.MethodGet, appsPath+"?page=0", viewer, "", 400, nil)
		})

		t.Run("extended compliance distinguishes unknown evidence and applies minimum OS", func(t *testing.T) {
			_, err := owner.Exec(`
				UPDATE mdme_devices SET compliance_status='unknown' WHERE tenant_id='1' AND device_id='shared-device';
				UPDATE mdme_devices SET compliance_status='non_compliant', os_version='Android 13', risk_score=NULL
				WHERE tenant_id='1' AND device_id='another-device';
				INSERT INTO mdme_devices (tenant_id,device_id,device_name,platform,os_version,compliance_status,encryption_enabled)
				VALUES ('1','mdme-policy-pass','New Android','android','Android 16','compliant',FALSE),
				       ('1','mdme-policy-win','Windows laptop','windows','10.0','unknown',NULL),
				       ('1','mdme-policy-bad','iOS phone','ios','20','unknown',TRUE);
				INSERT INTO mdme_policies (tenant_id,policy_id,name,platform,enabled,min_os_version,created_by)
				VALUES ('1','mdme-min-all','Fleet baseline','all',TRUE,'12','fixture'),
				       ('1','mdme-min-android','Android baseline','android',TRUE,'14','fixture'),
				       ('1','mdme-min-ios','Malformed import','ios',TRUE,'invalid','fixture'),
				       ('1','mdme-min-disabled','Disabled policy','android',FALSE,'99','fixture');
				INSERT INTO mdme_apps (tenant_id,device_id,app_id,app_name,bundle_id,status)
				VALUES ('1','mdme-orphan','orphan-blocked','Orphan app','test.orphan','blocked');`)
			if err != nil {
				t.Fatal(err)
			}

			const compliancePath = "/api/mdme/compliance"
			const policiesPath = "/api/mdme/policies"
			type counts struct{ Passed, Failed, Unknown int }
			var result struct {
				Total, Compliant, Unknown int
				NonCompliant              int `json:"non_compliant"`
				Controls                  []struct {
					Control string
					counts
				}
				Violations []struct {
					Violation string
					Count     int
				}
				NonCompliantDevices []struct {
					Name string `json:"device_name"`
					Risk *int   `json:"risk_score"`
				} `json:"non_compliant_devices"`
			}
			response := request(t, http.MethodGet, compliancePath, viewer, "", 200, &result)
			if result.Total != 5 || result.Compliant != 1 || result.NonCompliant != 1 || result.Unknown != 3 ||
				len(result.NonCompliantDevices) != 1 || result.NonCompliantDevices[0].Name != "Office phone" ||
				result.NonCompliantDevices[0].Risk != nil || response.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatalf("incorrect recorded compliance statuses: %+v", result)
			}
			control := map[string]counts{}
			for _, entry := range result.Controls {
				control[entry.Control] = entry.counts
			}
			if control["Minimum OS Version"] != (counts{Passed: 1, Failed: 2, Unknown: 2}) ||
				control["Device Encryption"] != (counts{Passed: 2, Failed: 1, Unknown: 2}) {
				t.Fatalf("incorrect control evidence: %+v", control)
			}
			violations := map[string]int{}
			for _, entry := range result.Violations {
				violations[entry.Violation] = entry.Count
			}
			if violations["OS below minimum version"] != 2 || violations["Encryption disabled"] != 1 ||
				violations["Blocked app installed"] != 1 || violations["Screen lock not set"] != 0 {
				t.Fatalf("unknown or orphaned evidence became a violation: %+v", violations)
			}
			var policies []struct{ Name string }
			request(t, http.MethodGet, policiesPath, viewer, "", 200, &policies)
			if len(policies) != 4 {
				t.Fatalf("missing policy records: %+v", policies)
			}
			request(t, http.MethodGet, policiesPath, otherAdmin, "", 200, &policies)
			request(t, http.MethodGet, compliancePath, otherAdmin, "", 200, &result)
			if policies == nil || len(policies) != 0 || result.Total != 1 || len(result.NonCompliantDevices) != 0 {
				t.Fatalf("extended policy or compliance data crossed tenants: %+v, %+v", policies, result)
			}
		})

		t.Run("fleet dashboard and analytics use recorded inventory", func(t *testing.T) {
			_, err := owner.Exec(`
				UPDATE mdme_devices SET risk_score=NULL, last_checkin_at=NULL, department=NULL, enrolled_at=NULL
				WHERE tenant_id='1';
				UPDATE mdme_devices SET enrolled_at=date_trunc('month', now() AT TIME ZONE 'UTC')-interval '1 month',
					last_checkin_at='2026-12-16 10:00:00', risk_score=80, department='Field'
				WHERE tenant_id='1' AND device_id='shared-device';
				UPDATE mdme_devices SET enrolled_at=date_trunc('month', now() AT TIME ZONE 'UTC'),
					last_checkin_at='2026-12-16 11:00:00'
				WHERE tenant_id='1' AND device_id='another-device';
				UPDATE mdme_devices SET enrolled_at=now()+interval '1 month', risk_score=20
				WHERE tenant_id='1' AND device_id='mdme-policy-pass';
				UPDATE mdme_devices SET enrolled_at=now()-interval '7 months', rooted=NULL
				WHERE tenant_id='1' AND device_id='mdme-policy-win';
				INSERT INTO mdme_threats (tenant_id, threat_id, device_id, threat_type, title, status)
				VALUES ('1','mdme-fleet-threat','shared-device','fixture','Recorded open threat','open');`)
			if err != nil {
				t.Fatal(err)
			}
			const dashboardPath = "/api/mdme/dashboard"
			const analyticsPath = "/api/mdme/analytics"
			var dashboard struct {
				Total             int
				UnknownCompliance int      `json:"unknown_compliance"`
				OpenThreats       int      `json:"open_threats"`
				RiskObservations  int      `json:"risk_observations"`
				AverageRisk       *float64 `json:"avg_risk_score"`
				HealthScore       *int     `json:"health_score"`
				Checkins          []struct {
					Name string `json:"device_name"`
					Risk *int   `json:"risk_score"`
				} `json:"recent_checkins"`
			}
			res := request(t, http.MethodGet, dashboardPath, viewer, "", 200, &dashboard)
			if dashboard.Total != 5 || dashboard.UnknownCompliance != 3 || dashboard.OpenThreats != 1 ||
				dashboard.RiskObservations != 2 || dashboard.AverageRisk == nil || *dashboard.AverageRisk != 50 ||
				dashboard.HealthScore != nil || len(dashboard.Checkins) != 2 ||
				dashboard.Checkins[0].Name != "Office phone" || dashboard.Checkins[0].Risk != nil ||
				res.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatalf("incorrect dashboard evidence: %+v", dashboard)
			}
			request(t, http.MethodGet, dashboardPath, otherAdmin, "", 200, &dashboard)
			if dashboard.Total != 1 || dashboard.OpenThreats != 0 || len(dashboard.Checkins) != 0 {
				t.Fatalf("another tenant received fleet evidence: %+v", dashboard)
			}
			var analytics struct {
				Trend []struct {
					Month    string `json:"month_start"`
					Enrolled int
				} `json:"enrollment_trend"`
				OS []struct {
					Version *string `json:"os_version"`
					Count   int
				} `json:"os_distribution"`
				Departments []struct {
					Department *string
					Count      int
				} `json:"dept_distribution"`
				Apps []struct {
					Name  string `json:"app_name"`
					Count int    `json:"device_count"`
				} `json:"top_apps"`
			}
			request(t, http.MethodGet, analyticsPath, viewer, "", 200, &analytics)
			if len(analytics.Trend) != 6 || analytics.Trend[0].Month >= analytics.Trend[5].Month ||
				analytics.Trend[3].Enrolled != 0 || analytics.Trend[4].Enrolled != 1 || analytics.Trend[5].Enrolled != 1 {
				t.Fatalf("incorrect monthly enrollment counts: %+v", analytics.Trend)
			}
			if len(analytics.OS) == 0 || !slices.ContainsFunc(analytics.OS, func(row struct {
				Version *string `json:"os_version"`
				Count   int
			}) bool {
				return row.Version == nil && row.Count == 1
			}) ||
				len(analytics.Departments) != 2 || analytics.Departments[0].Department != nil || analytics.Departments[0].Count != 4 ||
				len(analytics.Apps) == 0 || analytics.Apps[0].Name != "Known approved" || analytics.Apps[0].Count != 2 {
				t.Fatalf("incorrect analytics counts: %+v", analytics)
			}
			for _, app := range analytics.Apps {
				if app.Name == "Orphan app" || app.Name == "Other risk" {
					t.Fatalf("orphan or cross-tenant app ranked in the fleet: %+v", app)
				}
			}
			request(t, http.MethodGet, analyticsPath, otherAdmin, "", 200, &analytics)
			if len(analytics.Apps) != 2 {
				t.Fatalf("another tenant received app groups: %+v", analytics.Apps)
			}
		})

		t.Run("extended threat triage is authorized and audited atomically", func(t *testing.T) {
			const list = "/api/mdme/threats"
			const finding = list + "/mdme-fleet-threat"
			t.Cleanup(func() {
				if _, err := owner.Exec(`GRANT INSERT ON mdme_audit TO xcloak_app`); err != nil {
					t.Error(err)
				}
			})

			type threatList struct {
				Threats []struct {
					ID         string     `json:"threat_id"`
					Device     *string    `json:"device_name"`
					ResolvedBy *string    `json:"resolved_by"`
					ResolvedAt *time.Time `json:"resolved_at"`
					Status     string
				}
				Summary struct{ Open, Investigating, Resolved int }
			}
			var results threatList
			response := request(t, http.MethodGet, list, viewer, "", 200, &results)
			if results.Summary.Open != 1 || len(results.Threats) != 1 ||
				results.Threats[0].ID != "mdme-fleet-threat" || results.Threats[0].Device != nil ||
				response.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatalf("missing recorded finding with optional fields: %+v", results)
			}
			request(t, http.MethodGet, list, otherAdmin, "", 200, &results)
			if results.Threats == nil || len(results.Threats) != 0 || results.Summary.Open != 0 {
				t.Fatalf("other tenant could read this finding: %+v", results)
			}
			request(t, http.MethodPatch, finding, viewer, `{"status":"resolved"}`, 403, nil)
			request(t, http.MethodPatch, finding, otherAdmin, `{"status":"investigating"}`, 404, nil)
			request(t, http.MethodPatch, finding, analyst, `{"status":"arbitrary"}`, 400, nil)
			request(t, http.MethodPatch, finding, analyst, `{"status":"investigating"}`, 200, nil)
			request(t, http.MethodGet, list, viewer, "", 200, &results)
			if results.Summary.Investigating != 1 || results.Threats[0].ResolvedBy != nil || results.Threats[0].ResolvedAt != nil {
				t.Fatalf("investigation was presented as resolution: %+v", results)
			}

			if _, err := owner.Exec(`REVOKE INSERT ON mdme_audit FROM xcloak_app`); err != nil {
				t.Fatal(err)
			}
			request(t, http.MethodPatch, finding, analyst, `{"status":"resolved"}`, 503, nil)
			request(t, http.MethodGet, list, viewer, "", 200, &results)
			if results.Summary.Investigating != 1 || results.Summary.Resolved != 0 {
				t.Fatalf("failed audit left a partial update: %+v", results)
			}
			if _, err := owner.Exec(`GRANT INSERT ON mdme_audit TO xcloak_app`); err != nil {
				t.Fatal(err)
			}
			request(t, http.MethodPatch, finding, analyst, `{"status":"resolved"}`, 200, nil)
			request(t, http.MethodPatch, finding, analyst, `{"status":"resolved"}`, 200, nil)
			request(t, http.MethodPatch, finding, analyst, `{"status":"investigating"}`, 409, nil)
			request(t, http.MethodGet, list, viewer, "", 200, &results)
			if results.Summary.Resolved != 1 || results.Threats[0].ResolvedAt == nil ||
				results.Threats[0].ResolvedBy == nil || *results.Threats[0].ResolvedBy != "fixture-analyst" {
				t.Fatalf("missing persisted resolution: %+v", results)
			}
			var auditCount int
			if err := owner.QueryRow(`
				SELECT count(*) FROM mdme_audit WHERE tenant_id='1' AND object_id='mdme-fleet-threat' AND action='threat_updated'
			`).Scan(&auditCount); err != nil || auditCount != 2 {
				t.Fatalf("expected exactly two audited changes, got %d: %v", auditCount, err)
			}
			if _, err := owner.Exec(`REVOKE SELECT ON mdme_threats FROM xcloak_app`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`GRANT SELECT ON mdme_threats TO xcloak_app`); err != nil {
					t.Error(err)
				}
			})
			request(t, http.MethodGet, list, viewer, "", 503, nil)
		})

		if _, err := owner.Exec(`REVOKE SELECT ON mdme_apps, mdme_devices, mdme_policies FROM xcloak_app`); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, listPath+"/shared-device", viewer, "", 503, nil)
		request(t, http.MethodGet, listPath, viewer, "", 503, nil)
		request(t, http.MethodGet, "/api/mdme/apps", viewer, "", 503, nil)
		request(t, http.MethodGet, "/api/mdme/policies", viewer, "", 503, nil)
		request(t, http.MethodGet, "/api/mdme/compliance", viewer, "", 503, nil)
		request(t, http.MethodGet, "/api/mdme/dashboard", viewer, "", 503, nil)
		request(t, http.MethodGet, "/api/mdme/analytics", viewer, "", 503, nil)
	})

	t.Run("PostgreSQL isolates Android command records by device tenant", func(t *testing.T) {
		var localDevice, remoteDevice int
		for _, fixture := range []struct {
			tenant int
			id     *int
		}{{1, &localDevice}, {2, &remoteDevice}} {
			if err := owner.QueryRow(`INSERT INTO mdm_devices (tenant_id, udid, platform)
				VALUES ($1, 'command-rls-fixture', 'android') RETURNING id`, fixture.tenant).Scan(fixture.id); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := owner.Exec(`DELETE FROM mdm_devices WHERE id=$1`, *fixture.id); err != nil {
					t.Error(err)
				}
			})
		}
		var localCommand, remoteCommand, mismatchedCommand int
		for _, fixture := range []struct {
			tenant, device int
			id             *int
		}{{1, localDevice, &localCommand}, {2, remoteDevice, &remoteCommand}, {1, remoteDevice, &mismatchedCommand}} {
			if err := owner.QueryRow(`INSERT INTO mdm_commands (tenant_id, device_id, command_type)
				VALUES ($1,$2,'collect_apps') RETURNING id`, fixture.tenant, fixture.device).Scan(fixture.id); err != nil {
				t.Fatal(err)
			}
		}
		ids := pq.Array([]int{localCommand, remoteCommand, mismatchedCommand})
		var visible int
		if err := app.QueryRow(`SELECT count(*) FROM mdm_commands WHERE id=ANY($1)`, ids).Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("unscoped command query exposed %d rows: %v", visible, err)
		}
		ctx := context.Background()
		for _, fixture := range []struct{ tenant, command int }{{1, localCommand}, {2, remoteCommand}} {
			if err := database.WithTenantTx(ctx, fixture.tenant, func(tx *sql.Tx) error {
				var visibleID, count int
				if err := tx.QueryRow(`SELECT COALESCE(max(id),0), count(*) FROM mdm_commands WHERE id=ANY($1)`, ids).Scan(&visibleID, &count); err != nil {
					return err
				}
				if count != 1 || visibleID != fixture.command {
					return fmt.Errorf("tenant %d saw %d fixture rows up to id %d", fixture.tenant, count, visibleID)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		err := database.WithTenantTx(ctx, 1, func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO mdm_commands (tenant_id, device_id, command_type)
				VALUES (1,$1,'collect_apps')`, remoteDevice)
			return err
		})
		var denied *pq.Error
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatalf("cross-tenant device insert returned %v", err)
		}
		err = database.WithTenantTx(ctx, 1, func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE mdm_commands SET tenant_id=2, device_id=$2 WHERE id=$1`, localCommand, remoteDevice)
			return err
		})
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatalf("cross-tenant command reassignment returned %v", err)
		}
		if err := database.WithTenantTx(ctx, 1, func(tx *sql.Tx) error {
			result, err := tx.Exec(`DELETE FROM mdm_commands WHERE id=ANY($1)`, ids)
			if err != nil {
				return err
			}
			if count, err := result.RowsAffected(); err != nil || count != 1 {
				return fmt.Errorf("tenant-scoped cleanup deleted %d rows: %v", count, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := owner.QueryRow(`SELECT count(*) FROM mdm_commands WHERE id=ANY($1)`, ids).Scan(&visible); err != nil || visible != 2 {
			t.Fatalf("expected cleanup to preserve two foreign or mismatched records, got %d: %v", visible, err)
		}
	})

	t.Run("Android posture refresh uses the live command queue", func(t *testing.T) {
		const payload = `{"command_type":"collect_posture"}`
		var manual struct{ ID int }
		request(t, http.MethodPost, "/api/mdm/devices", admin, `{"udid":"manual-posture-fixture","platform":"android"}`, 200, &manual)
		request(t, http.MethodPost, fmt.Sprintf("/api/mdm/devices/%d/commands", manual.ID), admin, payload, 409, nil)
		request(t, http.MethodPost, fmt.Sprintf("/api/mdm/devices/%d/commands", manual.ID), admin, `{"command_type":"collect_apps"}`, 409, nil)

		var grant struct{ Token string }
		request(t, http.MethodPost, "/api/mdm/enrollment-tokens", admin, `{"label":"Posture QA","platform":"android"}`, 201, &grant)
		var device struct {
			ID    int    `json:"device_id"`
			Token string `json:"agent_token"`
		}
		enrollRequest(t, fmt.Sprintf(
			`{"enroll_token":%q,"device_identity":%q,"device_name":"Posture Android","os_version":"Android 16"}`,
			grant.Token, mobileIdentity("mdm-posture-refresh")), 200, &device)
		devicePath := fmt.Sprintf("/api/mdm/devices/%d", device.ID)
		commands := devicePath + "/commands"
		request(t, http.MethodPost, commands, viewer, payload, 403, nil)
		request(t, http.MethodPost, commands, otherAdmin, payload, 404, nil)
		var queued struct {
			ID     int `json:"command_id"`
			Status string
		}
		request(t, http.MethodPost, commands, admin, payload, 201, &queued)
		request(t, http.MethodPost, commands, admin, payload, 409, nil)
		var batch struct{ Commands []services.MDMCommand }
		request(t, http.MethodGet, commands+"/pending", device.Token, "", 200, &batch)
		if queued.Status != "pending" || len(batch.Commands) != 1 || batch.Commands[0].ID != queued.ID ||
			batch.Commands[0].CommandType != "collect_posture" || batch.Commands[0].Status != "sent" {
			t.Fatalf("unexpected queued posture command: %+v, %+v", queued, batch.Commands)
		}
		request(t, http.MethodPost, commands, admin, payload, 409, nil)
		request(t, http.MethodGet, commands+"/pending", device.Token, "", 200, &batch)
		if len(batch.Commands) != 0 {
			t.Fatalf("in-flight refresh was delivered again before the deadline: %+v", batch.Commands)
		}
		if _, err := owner.Exec(`UPDATE mdm_commands SET sent_at=NOW()-INTERVAL '11 minutes' WHERE id=$1`, queued.ID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, commands+"/pending", device.Token, "", 200, &batch)
		if len(batch.Commands) != 1 || batch.Commands[0].ID != queued.ID || batch.Commands[0].Status != "sent" {
			t.Fatalf("expired delivery did not return the original refresh: %+v", batch.Commands)
		}
		request(t, http.MethodPut, devicePath+"/checkin", device.Token, `{"os_version":"Android 16","battery_level":74}`, 200, nil)
		request(t, http.MethodPost, fmt.Sprintf("/api/mdm/commands/%d/acknowledge", queued.ID), device.Token, `{"success":true}`, 200, nil)
		request(t, http.MethodGet, commands, viewer, "", 200, &batch)
		if len(batch.Commands) != 1 || batch.Commands[0].Status != "acknowledged" || batch.Commands[0].AcknowledgedAt == nil {
			t.Fatalf("missing acknowledgement in command history: %+v", batch.Commands)
		}
	})

	t.Run("Android app inventory stores snapshots and isolates tenants", func(t *testing.T) {
		var grant struct{ Token string }
		request(t, http.MethodPost, "/api/mdm/enrollment-tokens", admin,
			`{"label":"Android inventory QA","platform":"android","max_uses":1,"expires_in":600}`, 201, &grant)
		var device struct {
			ID    int    `json:"device_id"`
			Token string `json:"agent_token"`
		}
		enrollRequest(t, fmt.Sprintf(
			`{"enroll_token":%q,"device_identity":%q,"device_name":"Android inventory QA","os_version":"Android 16"}`,
			grant.Token, mobileIdentity("mdm-app-inventory")), 200, &device)
		path := fmt.Sprintf("/api/mdm/devices/%d/apps", device.ID)
		commands := fmt.Sprintf("/api/mdm/devices/%d/commands", device.ID)
		const collectApps = `{"command_type":"collect_apps"}`
		var queued struct {
			ID int `json:"command_id"`
		}
		request(t, http.MethodPost, commands, viewer, collectApps, 403, nil)
		request(t, http.MethodPost, commands, otherAdmin, collectApps, 404, nil)
		request(t, http.MethodPost, commands, admin, collectApps, 201, &queued)
		request(t, http.MethodPost, commands, admin, collectApps, 409, nil)
		var batch struct{ Commands []services.MDMCommand }
		request(t, http.MethodGet, commands+"/pending", device.Token, "", 200, &batch)
		if len(batch.Commands) != 1 || batch.Commands[0].ID != queued.ID ||
			batch.Commands[0].CommandType != "collect_apps" || batch.Commands[0].Status != "sent" {
			t.Fatalf("unexpected delivered inventory command: %+v", batch.Commands)
		}

		var snapshot services.DeviceAppSnapshot
		request(t, http.MethodGet, path, viewer, "", 200, &snapshot)
		if snapshot.CapturedAt != nil || snapshot.Apps == nil || len(snapshot.Apps) != 0 {
			t.Fatalf("new device reported an inventory: %+v", snapshot)
		}
		request(t, http.MethodPost, path, device.Token, `{"apps":[
			{"package_name":"test.android.open","app_name":"Open","version":"2","is_system_app":true,"dangerous_permissions":["android.permission.CAMERA"]},
			{"package_name":"test.android.store","installer":"com.android.vending"}
		]}`, 200, nil)
		request(t, http.MethodPost, fmt.Sprintf("/api/mdm/commands/%d/acknowledge", queued.ID),
			device.Token, `{"success":true}`, 200, nil)
		request(t, http.MethodGet, commands, viewer, "", 200, &batch)
		if len(batch.Commands) != 1 || batch.Commands[0].Status != "acknowledged" {
			t.Fatalf("missing inventory command acknowledgement: %+v", batch.Commands)
		}
		response := request(t, http.MethodGet, path, viewer, "", 200, &snapshot)
		if response.Header().Get("Cache-Control") != "private, no-store" || snapshot.CapturedAt == nil ||
			len(snapshot.Apps) != 2 || snapshot.Apps[0].PackageName != "test.android.open" ||
			snapshot.Apps[0].Installer != "" || !snapshot.Apps[0].IsSystemApp ||
			len(snapshot.Apps[0].DangerousPermissions) != 1 ||
			snapshot.Apps[0].DangerousPermissions[0] != "android.permission.CAMERA" ||
			snapshot.Apps[1].Installer != "com.android.vending" {
			t.Fatalf("unexpected Android app snapshot: %+v", snapshot)
		}
		request(t, http.MethodGet, path, otherAdmin, "", 404, nil)
		request(t, http.MethodGet, path, device.Token, "", 401, nil)
		var visible int
		if err := app.QueryRow(`SELECT count(*) FROM mdm_device_apps WHERE device_id=$1`, device.ID).Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("unscoped inventory query visible=%d: %v", visible, err)
		}

		request(t, http.MethodPost, path, device.Token, `{"apps":[{"package_name":"test.android.replacement"}]}`, 200, nil)
		request(t, http.MethodPost, path, device.Token, `{"apps":[]}`, 200, nil)
		request(t, http.MethodPost, path, device.Token, `{"apps":[{"package_name":"duplicate"},{"package_name":"duplicate"}]}`, 400, nil)
		request(t, http.MethodPost, path, device.Token, `{"apps":[{"package_name":" "}]}`, 400, nil)
		request(t, http.MethodGet, path, admin, "", 200, &snapshot)
		if snapshot.CapturedAt == nil || len(snapshot.Apps) != 1 || snapshot.Apps[0].PackageName != "test.android.replacement" {
			t.Fatalf("replacement snapshot retained old data or was cleared by an empty poll: %+v", snapshot.Apps)
		}
		devicePath := fmt.Sprintf("/api/mdm/devices/%d", device.ID)
		var details services.MDMDevice
		request(t, http.MethodGet, devicePath, viewer, "", 200, &details)
		if details.TotalAppCount != 1 || details.LastAppScanAt == nil ||
			details.AppSnapshotReceivedAt == nil || !details.AppSnapshotReceivedAt.Equal(*snapshot.CapturedAt) {
			t.Fatalf("snapshot totals were not recorded: %+v", details)
		}
		lastScan := *details.LastAppScanAt
		request(t, http.MethodPost, devicePath+"/threat-scan", device.Token, `{}`, 400, nil)
		request(t, http.MethodPost, devicePath+"/threat-scan", device.Token,
			`{"total_apps":2,"system_app_count":2,"sideloaded_count":1}`, 400, nil)
		request(t, http.MethodPost, devicePath+"/threat-scan", "tok-aaa",
			`{"total_apps":4,"system_app_count":1,"sideloaded_count":1}`, 403, nil)
		request(t, http.MethodGet, devicePath, viewer, "", 200, &details)
		if details.TotalAppCount != 1 || details.LastAppScanAt == nil || !details.LastAppScanAt.Equal(lastScan) {
			t.Fatalf("rejected scan altered inventory counts: %+v", details)
		}
		request(t, http.MethodPost, devicePath+"/threat-scan", device.Token,
			`{"total_apps":4,"system_app_count":1,"sideloaded_count":1}`, 200, nil)
		request(t, http.MethodGet, devicePath, viewer, "", 200, &details)
		if details.TotalAppCount != 4 || details.SystemAppCount != 1 || details.LastAppScanAt == nil || details.LastAppScanAt.Before(lastScan) {
			t.Fatalf("legacy scan summary did not update counts: %+v", details)
		}
		var inventory struct {
			Devices []services.MDMDevice `json:"devices"`
		}
		request(t, http.MethodGet, "/api/mdm/devices", viewer, "", 200, &inventory)
		var fleetSnapshotAt *time.Time
		for _, listed := range inventory.Devices {
			if listed.ID == device.ID {
				fleetSnapshotAt = listed.AppSnapshotReceivedAt
				break
			}
		}
		if fleetSnapshotAt == nil || !fleetSnapshotAt.Equal(*snapshot.CapturedAt) {
			t.Fatalf("fleet snapshot time after a legacy count-only scan = %v, want %v", fleetSnapshotAt, snapshot.CapturedAt)
		}

		request(t, http.MethodPost, commands, admin, collectApps, 201, &queued)
		var otherCommand struct {
			ID int `json:"command_id"`
		}
		request(t, http.MethodPost, commands, admin, `{"command_type":"sync"}`, 201, &otherCommand)
		for attempt := 1; attempt <= 3; attempt++ {
			request(t, http.MethodGet, commands+"/pending", device.Token, "", 200, &batch)
			if attempt == 1 {
				if len(batch.Commands) != 2 {
					t.Fatalf("first delivery batch did not include both commands: %+v", batch.Commands)
				}
			} else if len(batch.Commands) != 1 || batch.Commands[0].ID != queued.ID {
				t.Fatalf("delivery attempt %d should contain only the original inventory request: %+v", attempt, batch.Commands)
			}
			if _, err := owner.Exec(`UPDATE mdm_commands SET sent_at=NOW()-INTERVAL '11 minutes' WHERE id IN ($1,$2)`, queued.ID, otherCommand.ID); err != nil {
				t.Fatal(err)
			}
		}
		request(t, http.MethodGet, commands+"/pending", device.Token, "", 200, &batch)
		if len(batch.Commands) != 0 {
			t.Fatalf("command was delivered after the retry limit: %+v", batch.Commands)
		}
		request(t, http.MethodGet, commands, viewer, "", 200, &batch)
		commandStatuses := make(map[int]string)
		for _, command := range batch.Commands {
			commandStatuses[command.ID] = command.Status
		}
		if commandStatuses[queued.ID] != "timed_out" || commandStatuses[otherCommand.ID] != "sent" {
			t.Fatalf("unexpected statuses after refresh lease expired: %+v", commandStatuses)
		}
		cancelPath := func(id int) string { return fmt.Sprintf("%s/%d/cancel", commands, id) }
		request(t, http.MethodPost, cancelPath(queued.ID), admin, "", 409, nil)
		request(t, http.MethodPost, cancelPath(otherCommand.ID), admin, "", 404, nil)
		request(t, http.MethodPost, commands, admin, collectApps, 201, &queued)
		pendingID := queued.ID
		if _, err := owner.Exec(`UPDATE mdm_commands SET queued_at=NOW()-INTERVAL '2 hours' WHERE id=$1`, pendingID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, commands+"?limit=1", viewer, "", 200, &batch)
		if len(batch.Commands) != 1 || batch.Commands[0].ID != pendingID {
			t.Fatalf("older active refresh was hidden by recent history: %+v", batch.Commands)
		}
		request(t, http.MethodPost, cancelPath(pendingID), viewer, "", 403, nil)
		request(t, http.MethodPost, cancelPath(pendingID), otherAdmin, "", 404, nil)
		request(t, http.MethodPost, fmt.Sprintf("/api/mdm/devices/%d/commands/%d/cancel", device.ID+100, pendingID), admin, "", 404, nil)
		request(t, http.MethodPost, cancelPath(pendingID), admin, "", 204, nil)
		request(t, http.MethodPost, cancelPath(pendingID), admin, "", 204, nil)
		request(t, http.MethodGet, commands+"/pending", device.Token, "", 200, &batch)
		if len(batch.Commands) != 0 {
			t.Fatalf("agent received a cancelled refresh: %+v", batch.Commands)
		}
		request(t, http.MethodPost, commands, admin, collectApps, 201, &queued)
		request(t, http.MethodGet, commands+"/pending", device.Token, "", 200, &batch)
		if len(batch.Commands) != 1 || batch.Commands[0].ID != queued.ID || batch.Commands[0].Status != "sent" {
			t.Fatalf("replacement refresh did not reach the agent: %+v", batch.Commands)
		}
		request(t, http.MethodPost, cancelPath(queued.ID), admin, "", 204, nil)
		request(t, http.MethodPost, fmt.Sprintf("/api/mdm/commands/%d/acknowledge", queued.ID), device.Token, `{"success":true}`, 404, nil)
		var auditCount int
		if err := owner.QueryRow(`
			SELECT count(*) FROM audit_logs
			WHERE tenant_id=1 AND action='MDM_REFRESH_CANCELLED' AND username='fixture-admin'
			  AND details LIKE $1
		`, fmt.Sprintf("device_id=%d command_id=%%", device.ID)).Scan(&auditCount); err != nil || auditCount != 2 {
			t.Fatalf("expected two audited cancellations, got %d: %v", auditCount, err)
		}
		request(t, http.MethodPost, devicePath+"/block", admin, "{}", 200, nil)
		request(t, http.MethodPost, commands, admin, collectApps, 409, nil)
		request(t, http.MethodPost, devicePath+"/threat-scan", device.Token,
			`{"total_apps":8,"system_app_count":1}`, 403, nil)
	})

	t.Run("mobile compliance follows reported evidence and active policy", func(t *testing.T) {
		const policyPath = "/api/mdm/policies"
		var tenant int
		if err := owner.QueryRow(`INSERT INTO tenants (name, slug) VALUES ('MDM compliance QA', 'mdm-compliance-qa') RETURNING id`).Scan(&tenant); err != nil {
			t.Fatal(err)
		}
		manager := token(tenant, "admin", "mobile-compliance-qa", false)
		reader := token(tenant, "viewer", "mobile-compliance-reader", false)
		var grant struct{ Token string }
		request(t, http.MethodPost, "/api/mdm/enrollment-tokens", manager,
			`{"label":"Android QA","platform":"android","max_uses":2,"expires_in":600}`, 201, &grant)
		var device struct {
			ID    int    `json:"device_id"`
			Token string `json:"agent_token"`
		}
		enrollRequest(t, fmt.Sprintf(
			`{"enroll_token":%q,"device_identity":%q,"device_name":"Compliance Android","os_version":"Android 16"}`, grant.Token, mobileIdentity("mdm-compliance-android")), 200, &device)
		devicePath := fmt.Sprintf("/api/mdm/devices/%d", device.ID)
		summaryPath := "/api/mdm/compliance/summary"
		assertResult := func(status, reason string, ruleCount int) services.MDMDeviceCompliance {
			t.Helper()
			var result services.MDMDeviceCompliance
			request(t, http.MethodGet, devicePath+"/compliance", reader, "", 200, &result)
			if result.Status != status || result.Reason != reason || len(result.Results) != ruleCount {
				t.Fatalf("expected %s/%s/%d, got %+v", status, reason, ruleCount, result)
			}
			return result
		}
		assertResult("unknown", "no_applicable_rules", 0)
		request(t, http.MethodGet, devicePath+"/compliance", otherAdmin, "", 404, nil)
		request(t, http.MethodPost, policyPath, reader, `{}`, 403, nil)
		request(t, http.MethodPost, policyPath, manager, `{"name":"Invalid","rules":[{"rule_type":"min_os_version","value":"14 or 15"}]}`, 400, nil)
		request(t, http.MethodPost, policyPath, manager, `{"name":"Invalid","rules":[{"rule_type":"encryption_required","severity":"warning"}]}`, 400, nil)
		request(t, http.MethodPost, policyPath, manager, `{"name":"Invalid","rules":[{"rule_type":"encryption_required"},{"rule_type":"encryption_required"}]}`, 400, nil)
		var policy struct{ ID int }
		const rules = `[{"rule_type":"min_os_version","value":"14.0","severity":"medium"},{"rule_type":"encryption_required"},{"rule_type":"developer_mode_off"}]`
		policyBody := func(platform string, active bool) string {
			return fmt.Sprintf(`{"name":"Baseline QA","platforms":[%q],"is_active":%t,"rules":%s}`, platform, active, rules)
		}
		request(t, http.MethodPost, policyPath, manager, policyBody("ios", true), 201, &policy)
		policyURL := fmt.Sprintf("%s/%d", policyPath, policy.ID)
		assertResult("unknown", "no_applicable_rules", 0)
		request(t, http.MethodPut, policyURL, otherAdmin, policyBody("android", true), 404, nil)
		request(t, http.MethodPut, policyURL, manager, policyBody("android", true), 200, nil)
		request(t, http.MethodPut, devicePath+"/checkin", device.Token,
			`{"os_version":"Android 16","developer_mode_on":false}`, 200, nil)
		result := assertResult("unknown", "evidence_unavailable", 3)
		if result.Results[0].Status != "pass" || result.Results[1].Status != "unknown" || result.Results[2].Status != "unknown" {
			t.Fatalf("version or missing observation was misclassified: %+v", result.Results)
		}
		request(t, http.MethodPut, devicePath+"/checkin", device.Token,
			`{"os_version":"Android 16","is_encrypted":false}`, 200, nil)
		assertResult("non_compliant", "", 3)
		var summary services.MDMComplianceSummary
		request(t, http.MethodGet, summaryPath, reader, "", 200, &summary)
		if summary.Total != 1 || summary.NonCompliant != 1 || len(summary.TopFailures) != 1 || summary.TopFailures[0].RuleType != "encryption_required" {
			t.Fatalf("unexpected tenant rollup: %+v", summary)
		}
		request(t, http.MethodPut, devicePath+"/checkin", device.Token,
			`{"os_version":"Android 16","is_encrypted":true,"developer_mode_on":false,"developer_mode_observed":true}`, 200, nil)
		assertResult("compliant", "", 3)
		var detail services.MDMDevice
		request(t, http.MethodGet, devicePath, reader, "", 200, &detail)
		if detail.ComplianceStatus != "compliant" {
			t.Fatalf("inventory disagrees with compliance result: %+v", detail)
		}
		request(t, http.MethodPut, devicePath+"/checkin", device.Token,
			`{"os_version":"Android Baklava","developer_mode_on":false,"developer_mode_observed":true}`, 200, nil)
		result = assertResult("unknown", "evidence_unavailable", 3)
		if result.Results[0].Status != "unknown" || result.Results[1].Status != "unknown" {
			t.Fatalf("absent or invalid fresh evidence reused an older passing result: %+v", result.Results)
		}
		if _, err := owner.Exec(`UPDATE mdm_devices SET last_check_in=NOW()-interval '16 minutes' WHERE id=$1`, device.ID); err != nil {
			t.Fatal(err)
		}
		assertResult("unknown", "posture_stale", 3)
		request(t, http.MethodPost, devicePath+"/block", manager, "", 200, nil)
		request(t, http.MethodGet, summaryPath, reader, "", 200, &summary)
		if summary.Total != 0 || summary.Unknown != 0 || len(summary.TopFailures) != 0 {
			t.Fatalf("blocked device contributed to the live fleet summary: %+v", summary)
		}
		request(t, http.MethodPost, devicePath+"/unblock", manager, "", 200, nil)
		request(t, http.MethodPut, devicePath+"/checkin", device.Token,
			`{"os_version":"Android 16","is_encrypted":true,"developer_mode_on":false,"developer_mode_observed":true}`, 200, nil)
		request(t, http.MethodPut, policyURL, manager, policyBody("android", false), 200, nil)
		assertResult("unknown", "no_applicable_rules", 0)
		request(t, http.MethodDelete, policyURL, otherAdmin, "", 404, nil)
		request(t, http.MethodDelete, policyURL, manager, "", 204, nil)
		request(t, http.MethodDelete, policyURL, manager, "", 404, nil)
		var auditCount int
		if err := owner.QueryRow(`
			SELECT count(*) FROM audit_logs WHERE tenant_id=$1 AND username='mobile-compliance-qa'
			AND action IN ('MDM_POLICY_CREATED','MDM_POLICY_UPDATED','MDM_POLICY_DELETED')
		`, tenant).Scan(&auditCount); err != nil || auditCount != 4 {
			t.Fatalf("expected four policy audit events, got %d: %v", auditCount, err)
		}
	})

	t.Run("mobile identity migration keeps the authenticated legacy record", func(t *testing.T) {
		var agentID, deviceID int
		const legacyToken = "fixture-legacy-android-agent-token"
		if err := owner.QueryRow(`INSERT INTO agents (tenant_id,machine_id,hostname,os,platform_category,token_digest)
			VALUES (2,'legacy-build-id','Legacy Android','android','android',sha256(convert_to($1,'UTF8')))
			RETURNING id`, legacyToken).Scan(&agentID); err != nil {
			t.Fatal(err)
		}
		if err := owner.QueryRow(`INSERT INTO mdm_devices (tenant_id,agent_id,udid,device_name,platform)
			VALUES (2,$1,'legacy-build-id','Legacy Android','android') RETURNING id`, agentID).Scan(&deviceID); err != nil {
			t.Fatal(err)
		}
		checkIn := fmt.Sprintf("/api/mdm/devices/%d/checkin", deviceID)
		valid := fmt.Sprintf(`{"device_identity":%q,"os_version":"Android 16"}`, mobileIdentity("upgraded-legacy-phone"))
		other := fmt.Sprintf(`{"device_identity":%q,"os_version":"Android 16"}`, mobileIdentity("other-legacy-phone"))
		request(t, http.MethodPut, checkIn, "tok-aaa", valid, 403, nil)
		request(t, http.MethodPut, checkIn, legacyToken, `{"os_version":"Android 16"}`, 200, nil)
		request(t, http.MethodPut, checkIn, legacyToken, valid, 200, nil)
		request(t, http.MethodPut, checkIn, legacyToken, valid, 200, nil)
		request(t, http.MethodPut, checkIn, legacyToken, other, 409, nil)
		var stable string
		var linkedID int
		if err := owner.QueryRow(`SELECT device_identity,agent_id FROM mdm_devices WHERE id=$1`, deviceID).Scan(&stable, &linkedID); err != nil ||
			stable != mobileIdentity("upgraded-legacy-phone") || linkedID != agentID {
			t.Fatalf("the identity upgrade replaced the existing record or link: %v", err)
		}
		request(t, http.MethodGet, "/api/agents/me", legacyToken, "", 200, nil)
	})

	t.Run("mobile device access follows enrollment state", func(t *testing.T) {
		const identity = "/api/agents/me"
		deviceIdentity := mobileIdentity("mobile-lifecycle-fixture")
		type enrollment struct {
			DeviceID int    `json:"device_id"`
			AgentID  int    `json:"agent_id"`
			Token    string `json:"agent_token"`
		}
		enroll := func(grantPath string) enrollment {
			t.Helper()
			var grant struct{ Token string }
			request(t, http.MethodPost, grantPath, otherAdmin,
				`{"label":"Mobile lifecycle fixture","platform":"android","max_uses":1,"expires_in":600}`, 201, &grant)
			var result enrollment
			enrollRequest(t,
				fmt.Sprintf(`{"enroll_token":%q,"device_identity":%q,"device_name":"Lifecycle Android","push_token":"unused-push-fixture"}`, grant.Token, deviceIdentity),
				200, &result)
			return result
		}
		device := enroll("/api/mdm/enrollment-tokens")
		path := fmt.Sprintf("/api/mdm/devices/%d", device.DeviceID)
		commands := path + "/commands"
		poll := commands + "/pending"
		var list struct{ Devices []services.MDMDevice }
		listing := request(t, http.MethodGet, "/api/mdm/devices", otherAdmin, "", 200, &list)
		if strings.Contains(listing.Body.String(), "unused-push-fixture") {
			t.Fatal("the enrollment inventory exposed a device push token")
		}
		deviceRow := slices.IndexFunc(list.Devices, func(d services.MDMDevice) bool {
			return d.ID == device.DeviceID && d.Status == "enrolled" && d.DeviceName == "Lifecycle Android"
		})
		if deviceRow < 0 {
			t.Fatal("live inventory omitted the newly enrolled endpoint")
		}
		request(t, http.MethodPost, path+"/block", viewer, "", 403, nil)
		request(t, http.MethodPost, path+"/block", admin, "", 404, nil)
		payload := fmt.Sprintf(`{"udid":%q,"platform":"android"}`, list.Devices[deviceRow].UDID)
		request(t, http.MethodPost, "/api/mdm/devices", viewer, payload, 403, nil)
		request(t, http.MethodPost, "/api/mdm/devices", otherAdmin, payload, 409, nil)
		request(t, http.MethodPost, commands, admin, `{"command_type":"sync"}`, 404, nil)

		queue := func() int {
			t.Helper()
			var queued struct {
				ID int `json:"command_id"`
			}
			request(t, http.MethodPost, commands, otherAdmin, `{"command_type":"sync"}`, 201, &queued)
			return queued.ID
		}
		first := queue()
		ack := fmt.Sprintf("/api/mdm/commands/%d/acknowledge", first)
		request(t, http.MethodPost, ack, device.Token, `{"success":true}`, 404, nil)
		var batch struct{ Commands []services.MDMCommand }
		request(t, http.MethodGet, poll, device.Token, "", 200, &batch)
		if len(batch.Commands) != 1 || batch.Commands[0].ID != first || batch.Commands[0].Status != "sent" || batch.Commands[0].SentAt == nil {
			t.Fatalf("invalid claimed batch: %+v", batch.Commands)
		}
		request(t, http.MethodGet, poll, device.Token, "", 200, &batch)
		if len(batch.Commands) != 0 {
			t.Fatal("sent command was claimed twice")
		}
		agentPath := fmt.Sprintf("/api/agents/%d", device.AgentID)
		assertHeartbeat := func(want string) {
			t.Helper()
			var result struct {
				Heartbeat string `json:"heartbeat_state"`
			}
			request(t, http.MethodGet, agentPath, otherAdmin, "", 200, &result)
			if result.Heartbeat != want {
				t.Fatalf("heartbeat state=%q, want %q", result.Heartbeat, want)
			}
		}
		request(t, http.MethodPut, path+"/checkin", device.Token, "{}", 200, nil)
		assertHeartbeat("current")
		second := queue()
		request(t, http.MethodPost, path+"/block", otherAdmin, "", 200, nil)
		request(t, http.MethodPost, path+"/block", otherAdmin, "", 200, nil)
		var failure struct{ Code string }
		request(t, http.MethodGet, identity, device.Token, "", 403, &failure)
		if failure.Code != "device_blocked" {
			t.Fatalf("device denial code was %q", failure.Code)
		}
		assertHeartbeat("offline")
		request(t, http.MethodPut, path+"/checkin", device.Token, "{}", 403, nil)
		request(t, http.MethodPost, "/api/agents/heartbeat", device.Token, "{}", 403, nil)
		request(t, http.MethodPost, path+"/rotate-token", device.Token, "{}", 403, nil)
		request(t, http.MethodGet, poll, device.Token, "", 403, nil)
		request(t, http.MethodPost, ack, device.Token, `{"success":true}`, 403, nil)
		request(t, http.MethodPost, commands, otherAdmin, `{"command_type":"sync"}`, 409, nil)
		request(t, http.MethodGet, commands, otherAdmin, "", 200, &batch)
		if len(batch.Commands) != 2 || batch.Commands[0].ID != second ||
			batch.Commands[0].Status != "cancelled" || batch.Commands[1].Status != "cancelled" {
			t.Fatalf("pending and sent work was not cancelled: %+v", batch.Commands)
		}
		request(t, http.MethodGet, identity, "tok-aaa", "", 200, nil)
		request(t, http.MethodPost, path+"/unblock", otherAdmin, "", 200, nil)
		assertHeartbeat("offline")
		request(t, http.MethodGet, identity, device.Token, "", 200, nil)
		request(t, http.MethodPost, ack, device.Token, `{"success":true}`, 404, nil)
		request(t, http.MethodPut, path+"/checkin", device.Token, "{}", 200, nil)
		assertHeartbeat("current")
		queue()
		request(t, http.MethodDelete, path, otherAdmin, "", 200, nil)
		request(t, http.MethodDelete, path, otherAdmin, "", 200, nil)
		request(t, http.MethodGet, identity, device.Token, "", 401, nil)
		request(t, http.MethodPost, path+"/block", otherAdmin, "", 409, nil)
		request(t, http.MethodPost, path+"/unblock", otherAdmin, "", 409, nil)
		request(t, http.MethodPost, "/api/mdm/devices", otherAdmin, payload, 409, nil)

		var digest []byte
		var status, push string
		if err := owner.QueryRow(`
			SELECT d.status, d.push_token, a.token_digest FROM mdm_devices d JOIN agents a ON a.id=d.agent_id WHERE d.id=$1
		`, device.DeviceID).Scan(&status, &push, &digest); err != nil || status != "unenrolled" || push != "" || len(digest) != 0 {
			t.Fatalf("offboarding state=%q push present=%v digest present=%v err=%v", status, push != "", len(digest) != 0, err)
		}
		// An inconsistent legacy row must remain inaccessible even if a digest reappears.
		if _, err := owner.Exec(`UPDATE agents SET token_digest=sha256(convert_to($1, 'UTF8')) WHERE id=$2`, device.Token, device.AgentID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodGet, identity, device.Token, "", 401, nil)

		var auditCount int
		if err := owner.QueryRow(`
			SELECT count(*) FROM audit_logs
			WHERE tenant_id=2 AND action='MDM_ENROLLMENT_CHANGED' AND username='other-admin' AND details LIKE $1
		`, fmt.Sprintf("device_id=%d %%", device.DeviceID)).Scan(&auditCount); err != nil || auditCount != 3 {
			t.Fatalf("expected three audited changes, got %d: %v", auditCount, err)
		}
		if _, err := owner.Exec(`UPDATE agents SET token_digest=NULL WHERE id=$1`, device.AgentID); err != nil {
			t.Fatal(err)
		}
		recovered := enroll(path + "/recovery-grant")
		if recovered.DeviceID != device.DeviceID || recovered.AgentID != device.AgentID || recovered.Token == device.Token {
			t.Fatal("fresh enrollment lost endpoint continuity or reused its revoked credential")
		}
		request(t, http.MethodGet, identity, device.Token, "", 401, nil)
		request(t, http.MethodGet, identity, recovered.Token, "", 200, nil)
		request(t, http.MethodPost, path+"/unenroll", "tok-aaa", "", 404, nil)
		request(t, http.MethodPost, path+"/block", otherAdmin, "", 200, nil)
		request(t, http.MethodPost, path+"/unenroll", recovered.Token, "", 200, nil)
		request(t, http.MethodGet, identity, recovered.Token, "", 401, nil)
	})

	t.Run("enrollment stores digests and replaces prior endpoint credentials", func(t *testing.T) {
		const identity = "/api/agents/me"
		type grant struct {
			ID    int
			Token string
		}
		type credential struct {
			AgentID     int    `json:"agent_id"`
			DeviceID    int    `json:"device_id"`
			Token       string `json:"token"`
			MobileToken string `json:"agent_token"`
		}
		assertDigest := func(agentID int, token string) {
			t.Helper()
			var digest []byte
			err := owner.QueryRow(`SELECT token_digest FROM agents WHERE id=$1`, agentID).Scan(&digest)
			expected := sha256.Sum256([]byte(token))
			if err != nil || !slices.Equal(digest, expected[:]) {
				t.Fatalf("endpoint %d did not persist its credential digest: %v", agentID, err)
			}
			request(t, http.MethodGet, identity, fmt.Sprintf("%x", digest), "", http.StatusUnauthorized, nil)
		}
		issueDesktop := func(actor string) grant {
			t.Helper()
			var issued grant
			request(t, http.MethodPost, "/api/integrations/install-tokens", actor, `{"label":"Digest desktop fixture"}`, http.StatusOK, &issued)
			return issued
		}
		desktopBody := func(token string) string {
			return fmt.Sprintf(`{"install_token":%q,"machine_id":"credential-digest-desktop","hostname":"credential-digest","os":"Linux"}`, token)
		}
		const register = "/api/agents/register"
		initialGrant := issueDesktop(admin)
		var original, replaced credential
		request(t, http.MethodPost, register, "", desktopBody(initialGrant.Token), http.StatusOK, &original)
		assertDigest(original.AgentID, original.Token)

		// A credential for a different organization cannot replace the same machine's token.
		foreignGrant := issueDesktop(otherAdmin)
		body := desktopBody(foreignGrant.Token)
		request(t, http.MethodPost, register, "", body, http.StatusConflict, nil)
		var used bool
		if err := owner.QueryRow(`SELECT used FROM agent_install_tokens WHERE id=$1`, foreignGrant.ID).Scan(&used); err != nil || used {
			t.Fatalf("failed enrollment consumed another tenant's grant: %v", err)
		}
		request(t, http.MethodGet, identity, original.Token, "", http.StatusOK, nil)

		reissue := issueDesktop(admin)
		request(t, http.MethodPost, register, "", desktopBody(reissue.Token), http.StatusOK, &replaced)
		if replaced.AgentID != original.AgentID || original.Token == replaced.Token {
			t.Fatal("desktop recovery did not keep the endpoint ID and issue a replacement")
		}
		assertDigest(replaced.AgentID, replaced.Token)
		request(t, http.MethodPost, register, "", desktopBody(reissue.Token), http.StatusUnauthorized, nil)
		request(t, http.MethodGet, identity, original.Token, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, identity, replaced.Token, "", http.StatusOK, nil)

		var noCredentialID int
		if err := owner.QueryRow(`INSERT INTO agents (tenant_id, machine_id, hostname, os)
			VALUES (1, 'logsource-digest-fixture', 'virtual fixture', 'network') RETURNING id`).Scan(&noCredentialID); err != nil {
			t.Fatal(err)
		}
		request(t, http.MethodPost, fmt.Sprintf("/api/agents/%d/rotate-token", noCredentialID), admin, "", http.StatusNotFound, nil)

		const selfEnroll = "/api/mdm/self-enroll"
		mobileBody := func(token, endpoint string) string {
			return fmt.Sprintf(`{"enroll_token":%q,"device_identity":%q,"build_version":"same-build","device_name":"Digest mobile fixture"}`, token, mobileIdentity(endpoint))
		}
		enrollMobile := func(payload string, expected int, out any) *httptest.ResponseRecorder {
			t.Helper()
			enrollPeerSeq++
			peer := fmt.Sprintf("198.51.100.%d:%d", (enrollPeerSeq%250)+1, 20000+enrollPeerSeq)
			return requestFrom(t, peer, http.MethodPost, selfEnroll, "", payload, expected, out)
		}
		issueMobile := func(platform string) grant {
			t.Helper()
			var issued grant
			request(t, http.MethodPost, "/api/mdm/enrollment-tokens", otherAdmin,
				fmt.Sprintf(`{"label":"Mobile digest fixture","platform":%q,"max_uses":1,"expires_in":600}`, platform),
				http.StatusCreated, &issued)
			return issued
		}
		assertUnused := func(issued grant) {
			t.Helper()
			var count int
			if err := owner.QueryRow(`SELECT used_count FROM mdm_enrollment_tokens WHERE id=$1`, issued.ID).Scan(&count); err != nil || count != 0 {
				t.Fatalf("a rejected mobile enrollment consumed its grant: count=%d err=%v", count, err)
			}
		}
		const device = "credential-digest-mobile"
		wrongPlatform := issueMobile("ios")
		enrollMobile(mobileBody(wrongPlatform.Token, device), http.StatusUnauthorized, nil)
		assertUnused(wrongPlatform)

		// A legacy build identifier must not claim an existing desktop agent.
		issuedDesktopForMobileTenant := issueDesktop(otherAdmin)
		request(t, http.MethodPost, register, "", fmt.Sprintf(
			`{"install_token":%q,"machine_id":"digest-mobile-tenant-desktop","hostname":"desktop","os":"Linux"}`,
			issuedDesktopForMobileTenant.Token), http.StatusOK, nil)
		wrongChannel := issueMobile("android")
		enrollMobile(fmt.Sprintf(`{"enroll_token":%q,"udid":"digest-mobile-tenant-desktop"}`, wrongChannel.Token), http.StatusBadRequest, nil)
		assertUnused(wrongChannel)

		mobileGrant := issueMobile("android")
		var stored []byte
		expected := sha256.Sum256([]byte(mobileGrant.Token))
		if err := owner.QueryRow(`SELECT token_digest FROM mdm_enrollment_tokens WHERE id=$1`, mobileGrant.ID).Scan(&stored); err != nil || !slices.Equal(stored, expected[:]) {
			t.Fatalf("mobile grant digest was not stored: %v", err)
		}
		metadata := request(t, http.MethodGet, "/api/mdm/enrollment-tokens", otherAdmin, "", 200, nil)
		if strings.Contains(metadata.Body.String(), mobileGrant.Token) {
			t.Fatal("mobile grant list exposed a bearer secret")
		}
		request(t, http.MethodGet, "/api/mdm/enrollment-tokens", viewer, "", http.StatusForbidden, nil)
		mobileGrantPath := fmt.Sprintf("/api/mdm/enrollment-tokens/%d", mobileGrant.ID)
		request(t, http.MethodGet, mobileGrantPath, viewer, "", http.StatusForbidden, nil)
		request(t, http.MethodGet, mobileGrantPath, admin, "", http.StatusNotFound, nil)
		grantStatus := request(t, http.MethodGet, mobileGrantPath, otherAdmin, "", http.StatusOK, nil)
		if strings.Contains(grantStatus.Body.String(), mobileGrant.Token) {
			t.Fatal("the enrollment status response leaked its grant")
		}
		var enrolled, recovered credential
		response := enrollMobile(mobileBody(mobileGrant.Token, device), http.StatusOK, &enrolled)
		if response.Header().Get("Cache-Control") != "no-store" || enrolled.DeviceID <= 0 || enrolled.AgentID <= 0 {
			t.Fatal("mobile enrollment omitted its endpoint or did not protect the response from caching")
		}
		assertDigest(enrolled.AgentID, enrolled.MobileToken)

		enrollMobile(mobileBody(mobileGrant.Token, "different-udid"), http.StatusUnauthorized, nil)
		duplicateGrant := issueMobile("any")
		enrollMobile(mobileBody(duplicateGrant.Token, device), http.StatusConflict, nil)
		assertUnused(duplicateGrant)
		request(t, http.MethodGet, identity, enrolled.MobileToken, "", http.StatusOK, nil)

		var secondDevice credential
		enrollMobile(mobileBody(duplicateGrant.Token, "another-phone-same-build"), http.StatusOK, &secondDevice)
		if secondDevice.AgentID == enrolled.AgentID || secondDevice.DeviceID == enrolled.DeviceID {
			t.Fatal("two phones running the same build shared an enrollment")
		}
		request(t, http.MethodGet, identity, enrolled.MobileToken, "", http.StatusOK, nil)

		deviceURL := fmt.Sprintf("/api/mdm/devices/%d", enrolled.DeviceID)
		recoveryPath := deviceURL + "/recovery-grant"
		request(t, http.MethodPost, recoveryPath, otherAdmin, "", http.StatusConflict, nil)
		request(t, http.MethodPost, recoveryPath, admin, "", http.StatusNotFound, nil)
		request(t, http.MethodPost, recoveryPath, viewer, "", http.StatusForbidden, nil)
		request(t, http.MethodDelete, deviceURL, otherAdmin, "", http.StatusOK, nil)
		var obsoleteGrant, recoveryGrant grant
		request(t, http.MethodPost, recoveryPath, otherAdmin, "", http.StatusCreated, &obsoleteGrant)
		request(t, http.MethodPost, recoveryPath, otherAdmin, "", http.StatusCreated, &recoveryGrant)
		var offers []services.EnrollmentToken
		request(t, http.MethodGet, "/api/mdm/enrollment-tokens", otherAdmin, "", 200, &offers)
		if !slices.ContainsFunc(offers, func(g services.EnrollmentToken) bool { return g.ID == obsoleteGrant.ID && g.Status == "superseded" }) ||
			!slices.ContainsFunc(offers, func(g services.EnrollmentToken) bool { return g.ID == recoveryGrant.ID && g.Status == "active" }) {
			t.Fatal("grant inventory did not distinguish usable and superseded recovery grants")
		}

		enrollMobile(mobileBody(obsoleteGrant.Token, "replacement-phone"), http.StatusConflict, nil)
		assertUnused(obsoleteGrant)
		enrollMobile(mobileBody(recoveryGrant.Token, "another-phone-same-build"), http.StatusConflict, nil)
		assertUnused(recoveryGrant)
		enrollMobile(mobileBody(recoveryGrant.Token, "replacement-phone"), http.StatusOK, &recovered)
		enrollMobile(mobileBody(recoveryGrant.Token, "replacement-phone"), http.StatusUnauthorized, nil)
		if recovered.AgentID != enrolled.AgentID || recovered.DeviceID != enrolled.DeviceID || recovered.MobileToken == enrolled.MobileToken {
			t.Fatal("mobile recovery did not preserve the device link and rotate its credential")
		}
		assertDigest(recovered.AgentID, recovered.MobileToken)
		request(t, http.MethodGet, identity, enrolled.MobileToken, "", http.StatusUnauthorized, nil)
		request(t, http.MethodGet, identity, recovered.MobileToken, "", http.StatusOK, nil)

		devicePath := fmt.Sprintf("/api/mdm/devices/%d/checkin", enrolled.DeviceID)
		request(t, http.MethodPut, devicePath, recovered.MobileToken, `{"battery_level":70}`, http.StatusOK, nil)
		if _, err := owner.Exec(`UPDATE mdm_devices SET status='blocked' WHERE id=$1`, enrolled.DeviceID); err != nil {
			t.Fatal(err)
		}
		blockedGrant := issueMobile("android")
		enrollMobile(mobileBody(blockedGrant.Token, "replacement-phone"), http.StatusConflict, nil)
		assertUnused(blockedGrant)
		var mobileMachine string
		if err := owner.QueryRow(`SELECT machine_id FROM agents WHERE id=$1`, recovered.AgentID).Scan(&mobileMachine); err != nil {
			t.Fatal(err)
		}
		desktopGrantForBlockedMobile := issueDesktop(otherAdmin)
		request(t, http.MethodPost, register, "", fmt.Sprintf(
			`{"install_token":%q,"machine_id":%q,"hostname":"desktop","os":"Linux"}`, desktopGrantForBlockedMobile.Token, mobileMachine),
			http.StatusConflict, nil)
		assertDigest(recovered.AgentID, recovered.MobileToken)
		request(t, http.MethodPut, devicePath, recovered.MobileToken, "{}", http.StatusForbidden, nil)
		var status string
		if err := owner.QueryRow(`SELECT status FROM mdm_devices WHERE id=$1`, enrolled.DeviceID).Scan(&status); err != nil || status != "blocked" {
			t.Fatalf("an enrollment or check-in changed a blocked device: status=%q err=%v", status, err)
		}

		ratePeer := "203.0.113.50:45000"
		for i := 0; i < 10; i++ {
			requestFrom(t, ratePeer, http.MethodPost, selfEnroll, "", `{"enroll_token":"rate-limit-probe"}`, http.StatusBadRequest, nil)
		}
		requestFrom(t, ratePeer, http.MethodPost, selfEnroll, "", `{"enroll_token":"rate-limit-probe"}`, http.StatusTooManyRequests, nil)

		raceGrant := issueMobile("android")
		app.SetMaxOpenConns(2)
		defer app.SetMaxOpenConns(1)
		ready := make(chan struct{})
		results := make(chan int, 2)
		for i, machine := range []string{"mobile-use-limit-first", "mobile-use-limit-second"} {
			peer := fmt.Sprintf("203.0.113.%d:45010", 60+i)
			go func() {
				req := httptest.NewRequest(http.MethodPost, selfEnroll, strings.NewReader(mobileBody(raceGrant.Token, machine)))
				req.RemoteAddr = peer
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				<-ready
				mux.ServeHTTP(w, req)
				results <- w.Code
			}()
		}
		close(ready)
		codes := []int{<-results, <-results}
		slices.Sort(codes)
		if !slices.Equal(codes, []int{http.StatusOK, http.StatusUnauthorized}) {
			t.Fatalf("one-use mobile grant returned statuses %v", codes)
		}
		var devices int
		if err := owner.QueryRow(`SELECT count(*) FROM mdm_devices WHERE device_identity IN ($1,$2)`, mobileIdentity("mobile-use-limit-first"), mobileIdentity("mobile-use-limit-second")).Scan(&devices); err != nil || devices != 1 {
			t.Fatalf("a losing enrollment left a device behind: count=%d err=%v", devices, err)
		}
		firstClaim, secondClaim := issueMobile("android"), issueMobile("android")
		ready = make(chan struct{})
		for i, claim := range []grant{firstClaim, secondClaim} {
			peer := fmt.Sprintf("203.0.113.%d:45020", 70+i)
			go func() {
				req := httptest.NewRequest(http.MethodPost, selfEnroll, strings.NewReader(mobileBody(claim.Token, "same-device-parallel-grants")))
				req.RemoteAddr = peer
				req.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				<-ready
				mux.ServeHTTP(response, req)
				results <- response.Code
			}()
		}
		close(ready)
		codes = []int{<-results, <-results}
		slices.Sort(codes)
		if !slices.Equal(codes, []int{http.StatusOK, http.StatusConflict}) {
			t.Fatalf("parallel enrollment of a device returned %v", codes)
		}
		var usedCount int
		if err := owner.QueryRow(`SELECT sum(used_count) FROM mdm_enrollment_tokens WHERE id IN ($1,$2)`, firstClaim.ID, secondClaim.ID).Scan(&usedCount); err != nil || usedCount != 1 {
			t.Fatalf("parallel duplicate enrollment consumed more than one grant: count=%d err=%v", usedCount, err)
		}

	})
}
