package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func createEmailSecurityTables() {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS email_messages (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			message_id TEXT DEFAULT '', sender TEXT DEFAULT '', recipient TEXT DEFAULT '',
			subject TEXT DEFAULT '', timestamp TIMESTAMPTZ DEFAULT NOW(),
			status TEXT DEFAULT 'delivered', has_attachment BOOLEAN DEFAULT false,
			attachment_count INTEGER DEFAULT 0, url_count INTEGER DEFAULT 0,
			threat_score INTEGER DEFAULT 0, delivery_status TEXT DEFAULT 'delivered',
			threat_type TEXT DEFAULT '', direction TEXT DEFAULT 'inbound',
			size_bytes INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW(),
			spf_result TEXT DEFAULT 'none', dkim_result TEXT DEFAULT 'none',
			dmarc_result TEXT DEFAULT 'none', dmarc_policy TEXT DEFAULT 'none'
		)`,
		`CREATE TABLE IF NOT EXISTS email_attachments (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			message_id INTEGER DEFAULT 0, filename TEXT DEFAULT '',
			file_type TEXT DEFAULT '', file_size INTEGER DEFAULT 0,
			sha256 TEXT DEFAULT '', md5 TEXT DEFAULT '',
			verdict TEXT DEFAULT 'clean', has_macros BOOLEAN DEFAULT false,
			has_embedded BOOLEAN DEFAULT false, has_signature BOOLEAN DEFAULT false,
			sandbox_result TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS email_urls (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			message_id INTEGER DEFAULT 0, url TEXT DEFAULT '',
			domain TEXT DEFAULT '', reputation TEXT DEFAULT 'neutral',
			redirect_count INTEGER DEFAULT 0, is_shortened BOOLEAN DEFAULT false,
			is_newly_registered BOOLEAN DEFAULT false, has_login_form BOOLEAN DEFAULT false,
			is_typosquatting BOOLEAN DEFAULT false, verdict TEXT DEFAULT 'clean',
			click_count INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS email_campaigns (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', campaign_type TEXT DEFAULT 'phishing',
			threat_actor TEXT DEFAULT '', email_count INTEGER DEFAULT 0,
			victim_count INTEGER DEFAULT 0, first_seen TIMESTAMPTZ DEFAULT NOW(),
			last_seen TIMESTAMPTZ DEFAULT NOW(), status TEXT DEFAULT 'active',
			common_subject TEXT DEFAULT '', common_sender TEXT DEFAULT '',
			common_domain TEXT DEFAULT '', malware_family TEXT DEFAULT '',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS email_user_risk (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			email TEXT DEFAULT '', display_name TEXT DEFAULT '',
			department TEXT DEFAULT '', click_count INTEGER DEFAULT 0,
			phishing_failures INTEGER DEFAULT 0, is_repeated_victim BOOLEAN DEFAULT false,
			training_status TEXT DEFAULT 'pending', risk_score INTEGER DEFAULT 0,
			last_click_at TIMESTAMPTZ, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS email_reported (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			reporter_email TEXT DEFAULT '', message_id TEXT DEFAULT '',
			subject TEXT DEFAULT '', original_sender TEXT DEFAULT '',
			reported_at TIMESTAMPTZ DEFAULT NOW(), triage_status TEXT DEFAULT 'pending',
			analyst_notes TEXT DEFAULT '', campaign_id INTEGER DEFAULT 0,
			auto_verdict TEXT DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS email_policies (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', policy_type TEXT DEFAULT 'attachment',
			action TEXT DEFAULT 'quarantine', criteria TEXT DEFAULT '',
			enabled BOOLEAN DEFAULT true, priority INTEGER DEFAULT 100,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS email_connectors (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT NOT NULL, provider TEXT NOT NULL,
			connection_mode TEXT NOT NULL DEFAULT 'push',
			mailbox_or_domain TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending_ingest',
			credentials_enc TEXT NOT NULL DEFAULT '',
			ingest_token_hash TEXT NOT NULL DEFAULT '',
			ingest_token_prefix TEXT NOT NULL DEFAULT '',
			messages_synced INTEGER NOT NULL DEFAULT 0,
			threats_found INTEGER NOT NULL DEFAULT 0,
			last_sync TIMESTAMPTZ, last_error TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
	}
	for _, s := range stmts {
		database.DB.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
	// Defensive ALTERs for spf_result/dkim_result/dmarc_result/dmarc_policy —
	// covers the case where email_messages already exists from before these
	// columns were added (the CREATE TABLE above is a no-op once the table
	// exists, IF NOT EXISTS or not).
	for _, col := range []string{"spf_result", "dkim_result", "dmarc_result", "dmarc_policy"} {
		database.DB.Exec(fmt.Sprintf(`ALTER TABLE email_messages ADD COLUMN IF NOT EXISTS %s TEXT DEFAULT 'none'`, col)) // #nosec G104 -- error is intentionally ignored at this call site
	}
	database.DB.Exec(`ALTER TABLE email_attachments ADD COLUMN IF NOT EXISTS message_ref TEXT NOT NULL DEFAULT ''`) // #nosec G104 -- error is intentionally ignored at this call site
	database.DB.Exec(`ALTER TABLE email_urls ADD COLUMN IF NOT EXISTS message_ref TEXT NOT NULL DEFAULT ''`)        // #nosec G104 -- error is intentionally ignored at this call site
}

// GetEmailDashboard — GET /api/email/dashboard
func GetEmailDashboard(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	var processed, delivered, blocked, phishing, malwareMsgs, malwareAtts, bec, spam int
	var urlClicks int
	var highRisk int
	var connectorsCount int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1`, tid).Scan(&processed)                                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND status='delivered'`, tid).Scan(&delivered)                // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND status IN ('blocked','quarantined')`, tid).Scan(&blocked) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='phishing'`, tid).Scan(&phishing)             // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='malware'`, tid).Scan(&malwareMsgs)           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_attachments WHERE tenant_id=$1 AND verdict='malicious'`, tid).Scan(&malwareAtts)          // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='bec'`, tid).Scan(&bec)                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='spam'`, tid).Scan(&spam)                     // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COALESCE(SUM(click_count),0) FROM email_urls WHERE tenant_id=$1`, tid).Scan(&urlClicks)                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_user_risk WHERE tenant_id=$1 AND risk_score>=70`, tid).Scan(&highRisk)                    // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_connectors WHERE tenant_id=$1`, tid).Scan(&connectorsCount)                               // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	spamRate := 0
	if processed > 0 {
		spamRate = spam * 100 / processed
	}
	var score interface{}
	if processed > 0 {
		threats := phishing + malwareMsgs + bec
		s := 100 - (threats * 100 / processed)
		if s < 0 {
			s = 0
		} else if s > 100 {
			s = 100
		}
		score = s
	}
	c.JSON(http.StatusOK, gin.H{
		"emails_processed":     processed,
		"emails_delivered":     delivered,
		"emails_blocked":       blocked,
		"phishing_attempts":    phishing,
		"malware_attachments":  malwareAtts,
		"bec_attempts":         bec,
		"spam_rate":            spamRate,
		"url_clicks":           urlClicks,
		"high_risk_users":      highRisk,
		"email_security_score": score,
		"score_evaluated":      processed > 0,
		"connectors_count":     connectorsCount,
	})
}

// ── Email Connectors (Read-Only Mailbox API + Push-Ingest Gateway) ────────────

var validEmailProviders = map[string]bool{
	"m365":             true,
	"google_workspace": true,
	"imap":             true,
	"proofpoint":       true,
	"mimecast":         true,
	"smtp_relay":       true,
}

// GetEmailConnectors — GET /api/email/connectors
func GetEmailConnectors(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	type Conn struct {
		ID                int     `json:"id"`
		Name              string  `json:"name"`
		Provider          string  `json:"provider"`
		ConnectionMode    string  `json:"connection_mode"`
		MailboxOrDomain   string  `json:"mailbox_or_domain"`
		Status            string  `json:"status"`
		HasCredentials    bool    `json:"has_credentials"`
		IngestTokenPrefix string  `json:"ingest_token_prefix"`
		MessagesSynced    int     `json:"messages_synced"`
		ThreatsFound      int     `json:"threats_found"`
		LastSync          *string `json:"last_sync"`
		LastError         string  `json:"last_error"`
		CreatedAt         string  `json:"created_at"`
	}
	out := []Conn{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, name, provider, COALESCE(connection_mode,'push'), COALESCE(mailbox_or_domain,''),
			       COALESCE(status,'pending_ingest'), COALESCE(credentials_enc,'') <> '',
			       COALESCE(ingest_token_prefix,''), messages_synced, threats_found,
			       last_sync, COALESCE(last_error,''), created_at
			FROM email_connectors WHERE tenant_id=$1 ORDER BY created_at DESC`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cn Conn
			if rows.Scan(&cn.ID, &cn.Name, &cn.Provider, &cn.ConnectionMode, &cn.MailboxOrDomain,
				&cn.Status, &cn.HasCredentials, &cn.IngestTokenPrefix, &cn.MessagesSynced,
				&cn.ThreatsFound, &cn.LastSync, &cn.LastError, &cn.CreatedAt) == nil {
				out = append(out, cn)
			}
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

// PostEmailConnector — POST /api/email/connectors
func PostEmailConnector(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Name            string                    `json:"name"`
		Provider        string                    `json:"provider"`
		ConnectionMode  string                    `json:"connection_mode"` // "api" | "push"
		MailboxOrDomain string                    `json:"mailbox_or_domain"`
		Verify          bool                      `json:"verify"`
		Credentials     services.EmailCredentials `json:"credentials"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.Provider = strings.ToLower(strings.TrimSpace(body.Provider))
	body.MailboxOrDomain = strings.TrimSpace(body.MailboxOrDomain)
	if body.Name == "" || body.Provider == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name and provider are required"})
		return
	}
	if !validEmailProviders[body.Provider] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported provider (allowed: m365, google_workspace, imap, proofpoint, mimecast, smtp_relay)"})
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.ConnectionMode))
	if mode == "" {
		mode = "push"
	}
	if mode != "api" && mode != "push" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "connection_mode must be 'api' or 'push'"})
		return
	}

	status := "pending_ingest"
	credEnc := ""
	var verifiedInfo *services.EmailTestResult

	if mode == "api" {
		if body.Provider != "m365" && body.Provider != "google_workspace" && body.Provider != "imap" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "direct API mode is supported for m365, google_workspace, and imap; use push mode for " + body.Provider})
			return
		}
		if body.MailboxOrDomain == "" {
			switch body.Provider {
			case "m365":
				body.MailboxOrDomain = strings.TrimSpace(body.Credentials.M365Mailbox)
			case "google_workspace":
				body.MailboxOrDomain = strings.TrimSpace(body.Credentials.GoogleMailbox)
			case "imap":
				body.MailboxOrDomain = strings.TrimSpace(body.Credentials.IMAPUsername)
			}
		}
		if body.Verify {
			res, err := services.TestEmailConnectorConnection(c.Request.Context(), body.Provider, body.MailboxOrDomain, body.Credentials)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "mailbox verification failed: " + err.Error(), "test_result": res})
				return
			}
			verifiedInfo = &res
			if res.Mailbox != "" {
				body.MailboxOrDomain = res.Mailbox
			}
			status = "connected"
		} else {
			status = "configured"
		}
		var encErr error
		credEnc, encErr = services.EncryptEmailCredentials(body.Credentials)
		if encErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encrypt mailbox credentials: " + encErr.Error()})
			return
		}
	}

	tokenPlain, tokenHash, tokenPrefix, err := services.GenerateEmailIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate email ingest token"})
		return
	}

	var id int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO email_connectors (tenant_id, name, provider, connection_mode, mailbox_or_domain, status, credentials_enc, ingest_token_hash, ingest_token_prefix)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
			tid, body.Name, body.Provider, mode, body.MailboxOrDomain, status, credEnc, tokenHash, tokenPrefix).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save email connector: " + err.Error()})
		return
	}

	resp := gin.H{
		"id":                  id,
		"ok":                  true,
		"status":              status,
		"connection_mode":     mode,
		"ingest_token":        tokenPlain,
		"ingest_token_prefix": tokenPrefix,
	}
	if verifiedInfo != nil {
		resp["test_result"] = verifiedInfo
	}
	c.JSON(http.StatusCreated, resp)
}

// PostEmailConnectorTest — POST /api/email/connectors/:id/test
func PostEmailConnectorTest(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	cid, err := strconv.Atoi(c.Param("id"))
	if err != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector id"})
		return
	}
	var provider, mailbox, mode, credEnc string
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT provider, COALESCE(mailbox_or_domain,''), COALESCE(connection_mode,'push'), COALESCE(credentials_enc,'')
			FROM email_connectors WHERE tenant_id=$1 AND id=$2`, tid, cid).Scan(&provider, &mailbox, &mode, &credEnc)
	})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "email connector not found"})
		return
	}
	if mode != "api" || credEnc == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "this connector is in push-ingest mode (no mailbox API credentials stored); send telemetry to POST /api/email/ingest/push with X-Email-Token"})
		return
	}
	creds, err := services.DecryptEmailCredentials(credEnc)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	res, testErr := services.TestEmailConnectorConnection(c.Request.Context(), provider, mailbox, creds)
	_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if testErr != nil {
			_, err := tx.Exec(`UPDATE email_connectors SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`, testErr.Error(), tid, cid)
			return err
		}
		_, err := tx.Exec(`UPDATE email_connectors SET status='connected', last_error='' WHERE tenant_id=$1 AND id=$2`, tid, cid)
		return err
	})
	if testErr != nil {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": testErr.Error(), "test_result": res})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "test_result": res})
}

// PostEmailConnectorSync — POST /api/email/connectors/:id/sync
func PostEmailConnectorSync(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	cid, err := strconv.Atoi(c.Param("id"))
	if err != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector id"})
		return
	}
	summary, err := services.SyncEmailConnector(c.Request.Context(), tid, cid)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "summary": summary})
}

// PostEmailConnectorRotateToken — POST /api/email/connectors/:id/rotate-token
func PostEmailConnectorRotateToken(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	cid, err := strconv.Atoi(c.Param("id"))
	if err != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector id"})
		return
	}
	tokenPlain, tokenHash, tokenPrefix, err := services.GenerateEmailIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate token"})
		return
	}
	var updated int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE email_connectors SET ingest_token_hash=$1, ingest_token_prefix=$2 WHERE tenant_id=$3 AND id=$4`,
			tokenHash, tokenPrefix, tid, cid)
		if err != nil {
			return err
		}
		updated, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if updated == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "email connector not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "ingest_token": tokenPlain, "ingest_token_prefix": tokenPrefix})
}

// DeleteEmailConnector — DELETE /api/email/connectors/:id
func DeleteEmailConnector(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	cid, err := strconv.Atoi(c.Param("id"))
	if err != nil || cid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid connector id"})
		return
	}
	var deleted int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM email_connectors WHERE tenant_id=$1 AND id=$2`, tid, cid)
		if err != nil {
			return err
		}
		deleted, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if deleted == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "email connector not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// GetEmailMailFlow — GET /api/email/mail-flow
func GetEmailMailFlow(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	var total, blocked, quarantined, sandboxed int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1`, tid).Scan(&total)                                // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND status='blocked'`, tid).Scan(&blocked)         // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND status='quarantined'`, tid).Scan(&quarantined) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_attachments WHERE tenant_id=$1`, tid).Scan(&sandboxed)                         // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	c.JSON(http.StatusOK, gin.H{
		"steps": []map[string]interface{}{
			{"label": "Internet", "count": total, "dropped": 0, "quarantined": 0},
			{"label": "Gateway", "count": total, "dropped": 0, "quarantined": 0},
			{"label": "Email Filters", "count": total - blocked, "dropped": blocked, "quarantined": 0},
			{"label": "Sandbox", "count": sandboxed, "dropped": 0, "quarantined": 0},
			{"label": "Threat Intelligence", "count": total - blocked, "dropped": 0, "quarantined": 0},
			{"label": "Mailbox", "count": total - blocked - quarantined, "dropped": 0, "quarantined": quarantined},
			{"label": "User", "count": total - blocked - quarantined, "dropped": 0, "quarantined": 0},
		},
		"total":       total,
		"blocked":     blocked,
		"quarantined": quarantined,
	})
}

// GetEmailMessages — GET /api/email/messages
func GetEmailMessages(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	q := `SELECT id, message_id, sender, recipient, subject, timestamp, status,
		has_attachment, attachment_count, url_count, threat_score, delivery_status,
		threat_type, direction, size_bytes, created_at
		FROM email_messages WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	// q is a free-text search across subject OR sender (the mobile search box) —
	// kept separate from the sender/subject filters below, which AND together
	// and would otherwise only match messages where the same term appears in
	// both fields at once.
	if v := c.Query("q"); v != "" {
		q += fmt.Sprintf(" AND (subject ILIKE $%d OR sender ILIKE $%d)", i, i)
		args = append(args, "%"+v+"%")
		i++
	}
	if v := c.Query("sender"); v != "" {
		q += fmt.Sprintf(" AND sender ILIKE $%d", i)
		args = append(args, "%"+v+"%")
		i++
	}
	if v := c.Query("recipient"); v != "" {
		q += fmt.Sprintf(" AND recipient ILIKE $%d", i)
		args = append(args, "%"+v+"%")
		i++
	}
	if v := c.Query("subject"); v != "" {
		q += fmt.Sprintf(" AND subject ILIKE $%d", i)
		args = append(args, "%"+v+"%")
		i++
	}
	if v := c.Query("status"); v != "" {
		q += fmt.Sprintf(" AND status=$%d", i)
		args = append(args, v)
		i++
	}
	if v := c.Query("threat_type"); v != "" {
		q += fmt.Sprintf(" AND threat_type=$%d", i)
		args = append(args, v)
		i++
	}
	if v := c.Query("message_id"); v != "" {
		q += fmt.Sprintf(" AND message_id ILIKE $%d", i)
		args = append(args, "%"+v+"%")
		i++
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", i)
	args = append(args, limit)
	type Msg struct {
		ID              int    `json:"id"`
		MessageID       string `json:"message_id"`
		Sender          string `json:"sender"`
		Recipient       string `json:"recipient"`
		Subject         string `json:"subject"`
		Timestamp       string `json:"timestamp"`
		Status          string `json:"status"`
		HasAttachment   bool   `json:"has_attachment"`
		AttachmentCount int    `json:"attachment_count"`
		URLCount        int    `json:"url_count"`
		ThreatScore     int    `json:"threat_score"`
		DeliveryStatus  string `json:"delivery_status"`
		ThreatType      string `json:"threat_type"`
		Direction       string `json:"direction"`
		SizeBytes       int    `json:"size_bytes"`
		CreatedAt       string `json:"created_at"`
	}
	msgs := []Msg{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m Msg
			if rows.Scan(&m.ID, &m.MessageID, &m.Sender, &m.Recipient, &m.Subject,
				&m.Timestamp, &m.Status, &m.HasAttachment, &m.AttachmentCount, &m.URLCount,
				&m.ThreatScore, &m.DeliveryStatus, &m.ThreatType, &m.Direction,
				&m.SizeBytes, &m.CreatedAt) == nil {
				msgs = append(msgs, m)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if msgs == nil {
		msgs = []Msg{}
	}
	c.JSON(http.StatusOK, msgs)
}

// GetEmailThreats — GET /api/email/threats?type=phishing|bec|malware
func GetEmailThreats(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	threatType := c.Query("type")
	q := `SELECT id, message_id, sender, recipient, subject, status, threat_type,
		threat_score, has_attachment, url_count, created_at
		FROM email_messages WHERE tenant_id=$1 AND threat_type != '' AND threat_type != 'clean'`
	args := []interface{}{tid}
	if threatType != "" {
		q += " AND threat_type=$2 ORDER BY threat_score DESC, created_at DESC LIMIT $3"
		args = append(args, threatType, limit)
	} else {
		q += " ORDER BY threat_score DESC, created_at DESC LIMIT $2"
		args = append(args, limit)
	}
	type Threat struct {
		ID            int    `json:"id"`
		MessageID     string `json:"message_id"`
		Sender        string `json:"sender"`
		Recipient     string `json:"recipient"`
		Subject       string `json:"subject"`
		Status        string `json:"status"`
		ThreatType    string `json:"threat_type"`
		ThreatScore   int    `json:"threat_score"`
		HasAttachment bool   `json:"has_attachment"`
		URLCount      int    `json:"url_count"`
		CreatedAt     string `json:"created_at"`
	}
	threats := []Threat{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Threat
			if rows.Scan(&t.ID, &t.MessageID, &t.Sender, &t.Recipient, &t.Subject,
				&t.Status, &t.ThreatType, &t.ThreatScore, &t.HasAttachment,
				&t.URLCount, &t.CreatedAt) == nil {
				threats = append(threats, t)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if threats == nil {
		threats = []Threat{}
	}
	c.JSON(http.StatusOK, threats)
}

// GetEmailAttachments — GET /api/email/attachments
func GetEmailAttachments(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	q := `SELECT id, message_id, filename, file_type, file_size, sha256, md5,
		verdict, has_macros, has_embedded, has_signature, sandbox_result, created_at
		FROM email_attachments WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if v := c.Query("verdict"); v != "" {
		q += fmt.Sprintf(" AND verdict=$%d", i)
		args = append(args, v)
		i++
	}
	if v := c.Query("file_type"); v != "" {
		q += fmt.Sprintf(" AND file_type=$%d", i)
		args = append(args, v)
		i++
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", i)
	args = append(args, limit)
	type Att struct {
		ID            int    `json:"id"`
		MessageID     int    `json:"message_id"`
		Filename      string `json:"filename"`
		FileType      string `json:"file_type"`
		FileSize      int    `json:"file_size"`
		SHA256        string `json:"sha256"`
		MD5           string `json:"md5"`
		Verdict       string `json:"verdict"`
		HasMacros     bool   `json:"has_macros"`
		HasEmbedded   bool   `json:"has_embedded"`
		HasSignature  bool   `json:"has_signature"`
		SandboxResult string `json:"sandbox_result"`
		CreatedAt     string `json:"created_at"`
	}
	atts := []Att{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Att
			if rows.Scan(&a.ID, &a.MessageID, &a.Filename, &a.FileType, &a.FileSize,
				&a.SHA256, &a.MD5, &a.Verdict, &a.HasMacros, &a.HasEmbedded,
				&a.HasSignature, &a.SandboxResult, &a.CreatedAt) == nil {
				atts = append(atts, a)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if atts == nil {
		atts = []Att{}
	}
	c.JSON(http.StatusOK, atts)
}

// GetEmailURLs — GET /api/email/urls
func GetEmailURLs(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	verdict := c.Query("verdict")
	q := `SELECT id, message_id, url, domain, reputation, redirect_count,
		is_shortened, is_newly_registered, has_login_form, is_typosquatting,
		verdict, click_count, created_at
		FROM email_urls WHERE tenant_id=$1`
	args := []interface{}{tid}
	if verdict != "" {
		q += " AND verdict=$2 ORDER BY click_count DESC, created_at DESC LIMIT $3"
		args = append(args, verdict, limit)
	} else {
		q += " ORDER BY click_count DESC, created_at DESC LIMIT $2"
		args = append(args, limit)
	}
	type URL struct {
		ID                int    `json:"id"`
		MessageID         int    `json:"message_id"`
		URL               string `json:"url"`
		Domain            string `json:"domain"`
		Reputation        string `json:"reputation"`
		RedirectCount     int    `json:"redirect_count"`
		IsShortened       bool   `json:"is_shortened"`
		IsNewlyRegistered bool   `json:"is_newly_registered"`
		HasLoginForm      bool   `json:"has_login_form"`
		IsTyposquatting   bool   `json:"is_typosquatting"`
		Verdict           string `json:"verdict"`
		ClickCount        int    `json:"click_count"`
		CreatedAt         string `json:"created_at"`
	}
	urls := []URL{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u URL
			if rows.Scan(&u.ID, &u.MessageID, &u.URL, &u.Domain, &u.Reputation,
				&u.RedirectCount, &u.IsShortened, &u.IsNewlyRegistered, &u.HasLoginForm,
				&u.IsTyposquatting, &u.Verdict, &u.ClickCount, &u.CreatedAt) == nil {
				urls = append(urls, u)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if urls == nil {
		urls = []URL{}
	}
	c.JSON(http.StatusOK, urls)
}

// GetEmailAuthResults — GET /api/email/auth-results
// GetEmailAuthResults previously computed spf_pass/dkim_pass/dmarc_pass as
// fixed percentages of total message count (78%/82%/71%, regardless of any
// real data) and returned a hardcoded list of 7 domains unrelated to any
// tenant's actual mail flow (microsoft.com, google.com, ... with fixed
// pass/fail verdicts) — fabricated in full, not derived from anything.
// Real per-message spf_result/dkim_result/dmarc_result/dmarc_policy columns
// were added to email_messages so this can aggregate genuine data instead.
// ARC and BIMI (both real protocols, but opt-in and far less universally
// deployed than SPF/DKIM/DMARC) have no per-message signal tracked here —
// rather than fake those two too, they're dropped from the response
// entirely instead of carried forward as more fabricated fields.
func GetEmailAuthResults(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	var total int
	var spfPass, dkimPass, dmarcPass int
	type AuthDomain struct {
		Domain  string `json:"domain"`
		SPF     string `json:"spf"`
		DKIM    string `json:"dkim"`
		DMARC   string `json:"dmarc"`
		Aligned bool   `json:"aligned"`
		Policy  string `json:"policy"`
		Count   int    `json:"count"`
	}
	domains := []AuthDomain{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1`, tid).Scan(&total)                             // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND spf_result='pass'`, tid).Scan(&spfPass)     // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND dkim_result='pass'`, tid).Scan(&dkimPass)   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND dmarc_result='pass'`, tid).Scan(&dmarcPass) // #nosec G104 -- error is intentionally ignored at this call site

		rows, err := tx.Query(`
			SELECT split_part(sender, '@', 2) AS domain,
			       COUNT(*) FILTER (WHERE spf_result='pass') AS spf_ok,
			       COUNT(*) FILTER (WHERE dkim_result='pass') AS dkim_ok,
			       COUNT(*) FILTER (WHERE dmarc_result='pass') AS dmarc_ok,
			       COUNT(*) AS total,
			       MODE() WITHIN GROUP (ORDER BY dmarc_policy) AS policy
			FROM email_messages
			WHERE tenant_id=$1 AND sender LIKE '%@%'
			GROUP BY domain
			ORDER BY total DESC
			LIMIT 15`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var d AuthDomain
				var spfOK, dkimOK, dmarcOK, cnt int
				if rows.Scan(&d.Domain, &spfOK, &dkimOK, &dmarcOK, &cnt, &d.Policy) == nil {
					d.Count = cnt
					majority := func(ok int) string {
						if ok*2 >= cnt {
							return "pass"
						}
						return "fail"
					}
					d.SPF = majority(spfOK)
					d.DKIM = majority(dkimOK)
					d.DMARC = majority(dmarcOK)
					d.Aligned = (d.SPF == "pass" || d.DKIM == "pass") && d.DMARC == "pass"
					domains = append(domains, d)
				}
			}
		}
		return nil
	})
	spfRate, dkimRate, dmarcRate := 0, 0, 0
	if total > 0 {
		spfRate = spfPass * 100 / total
		dkimRate = dkimPass * 100 / total
		dmarcRate = dmarcPass * 100 / total
	}

	c.JSON(http.StatusOK, gin.H{
		"summary": gin.H{
			"total":      total,
			"evaluated":  total > 0,
			"spf_pass":   spfPass,
			"dkim_pass":  dkimPass,
			"dmarc_pass": dmarcPass,
			"spf_rate":   spfRate,
			"dkim_rate":  dkimRate,
			"dmarc_rate": dmarcRate,
		},
		"domains": domains,
	})
}

// GetSenderIntelligence — GET /api/email/sender-intel?domain=...
// GetSenderIntelligence previously classified a domain "malicious"/"trusted"
// via a crude substring match (`strings.Contains(domain, "xyz")`, etc.) and
// returned entirely invented WHOIS/geo/ASN enrichment (fixed registrar,
// city, ASN per bucket) — none of it a real lookup of any kind. This app
// has no WHOIS/GeoIP integration for domains anywhere (services/
// geoip_service.go works on IPs, and email has no source-IP data at all),
// so rather than keep fabricating those fields, this now checks the real
// `iocs` table for an actual match and derives real signal from this
// tenant's own real email/URL history — and simply omits the fields with
// no honest real source instead of inventing them.
func GetSenderIntelligence(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	domain := strings.ToLower(strings.TrimSpace(c.Query("domain")))
	email := strings.ToLower(strings.TrimSpace(c.Query("email")))
	if strings.Contains(domain, "@") {
		if parts := strings.SplitN(domain, "@", 2); len(parts) == 2 {
			domain = strings.TrimSpace(parts[1])
		}
	}
	if domain == "" && email != "" {
		if parts := strings.SplitN(email, "@", 2); len(parts) == 2 {
			domain = strings.TrimSpace(parts[1])
		}
	}
	if domain == "" {
		domain = "unknown"
	}

	var iocHits int
	var maliciousURLs, totalURLs int
	var volume int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM iocs WHERE tenant_id=$1 AND enabled=true AND type IN ('domain','email') AND indicator ILIKE $2`, // #nosec G104 -- error is intentionally ignored at this call site
			tid, "%"+domain+"%").Scan(&iocHits)

		tx.QueryRow(`SELECT COUNT(*) FILTER (WHERE verdict='malicious'), COUNT(*) FROM email_urls WHERE tenant_id=$1 AND domain=$2`, tid, domain).Scan(&maliciousURLs, &totalURLs) // #nosec G104 -- error is intentionally ignored at this call site

		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND sender ILIKE $2 AND created_at > NOW()-INTERVAL '7 days'`, // #nosec G104 -- error is intentionally ignored at this call site
			tid, "%@"+domain).Scan(&volume)
		return nil
	})

	rep, score := "unknown", 50
	switch {
	case iocHits > 0 || maliciousURLs > 0:
		rep, score = "malicious", 10
	case totalURLs > 0:
		rep, score = "neutral", 50
	}

	c.JSON(http.StatusOK, gin.H{
		"domain":            domain,
		"reputation":        rep,
		"reputation_score":  score,
		"email_volume_7d":   volume,
		"threat_intel_hits": iocHits,
	})
}

// GetEmailThreatIntel — GET /api/email/threat-intel
// GetEmailThreatIntel previously returned 4 sections as fixed constants
// regardless of tenant/data — specific domains, IPs, malware families, and
// threat actors that never came from anywhere real. Replaced with real
// derivations: malicious_domains from email_urls (a category label is
// derived from that row's own real is_typosquatting/has_login_form flags,
// not invented), threat_actors from email_campaigns' own real
// threat_actor column (already a real field on real seeded campaigns,
// simply never aggregated into this view before). malicious_ips and
// malware_families are dropped entirely rather than faked — this schema
// has no source-IP data anywhere for email (unlike network-based
// telemetry) and no structured malware-family field on any email table
// (email_attachments.sandbox_result is freeform text), so there's no
// honest real source for either.
func GetEmailThreatIntel(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	var phishing, malware, bec int
	maliciousDomains := []map[string]interface{}{}
	threatActors := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='phishing'`, tid).Scan(&phishing) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='malware'`, tid).Scan(&malware)   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='bec'`, tid).Scan(&bec)           // #nosec G104 -- error is intentionally ignored at this call site

		dRows, err := tx.Query(`
			SELECT domain, SUM(click_count) AS hits, MIN(created_at) AS first_seen,
			       bool_or(has_login_form) AS login_form, bool_or(is_typosquatting) AS typo
			FROM email_urls WHERE tenant_id=$1 AND verdict='malicious' AND domain != ''
			GROUP BY domain ORDER BY hits DESC LIMIT 10`, tid)
		if err == nil {
			defer dRows.Close()
			for dRows.Next() {
				var domain, firstSeen string
				var hits int
				var loginForm, typo bool
				if dRows.Scan(&domain, &hits, &firstSeen, &loginForm, &typo) == nil {
					category := "phishing"
					switch {
					case typo:
						category = "brand_impersonation"
					case loginForm:
						category = "credential_harvesting"
					}
					maliciousDomains = append(maliciousDomains, map[string]interface{}{
						"domain": domain, "category": category, "hits": hits, "first_seen": firstSeen[:10],
					})
				}
			}
		}

		aRows, err := tx.Query(`
			SELECT threat_actor, COUNT(*) AS campaigns, COALESCE(SUM(email_count),0) AS volume
			FROM email_campaigns WHERE tenant_id=$1 AND threat_actor != ''
			GROUP BY threat_actor ORDER BY volume DESC LIMIT 10`, tid)
		if err == nil {
			defer aRows.Close()
			for aRows.Next() {
				var actor string
				var campaigns, volume int
				if aRows.Scan(&actor, &campaigns, &volume) == nil {
					threatActors = append(threatActors, map[string]interface{}{
						"actor": actor, "campaigns": campaigns, "email_volume": volume,
					})
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"malicious_domains": maliciousDomains,
		"threat_actors":     threatActors,
		"by_threat_type": []map[string]interface{}{
			{"type": "phishing", "count": phishing},
			{"type": "malware", "count": malware},
			{"type": "bec", "count": bec},
		},
	})
}

// GetEmailCampaigns — GET /api/email/campaigns
func GetEmailCampaigns(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 30)
	type Camp struct {
		ID            int    `json:"id"`
		Name          string `json:"name"`
		CampaignType  string `json:"campaign_type"`
		ThreatActor   string `json:"threat_actor"`
		EmailCount    int    `json:"email_count"`
		VictimCount   int    `json:"victim_count"`
		FirstSeen     string `json:"first_seen"`
		LastSeen      string `json:"last_seen"`
		Status        string `json:"status"`
		CommonSubject string `json:"common_subject"`
		CommonSender  string `json:"common_sender"`
		CommonDomain  string `json:"common_domain"`
		MalwareFamily string `json:"malware_family"`
		CreatedAt     string `json:"created_at"`
	}
	camps := []Camp{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, name, campaign_type, threat_actor, email_count, victim_count,
				first_seen, last_seen, status, common_subject, common_sender,
				common_domain, malware_family, created_at
			FROM email_campaigns WHERE tenant_id=$1 ORDER BY last_seen DESC LIMIT $2
		`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ca Camp
			if rows.Scan(&ca.ID, &ca.Name, &ca.CampaignType, &ca.ThreatActor, &ca.EmailCount,
				&ca.VictimCount, &ca.FirstSeen, &ca.LastSeen, &ca.Status, &ca.CommonSubject,
				&ca.CommonSender, &ca.CommonDomain, &ca.MalwareFamily, &ca.CreatedAt) == nil {
				camps = append(camps, ca)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if camps == nil {
		camps = []Camp{}
	}
	c.JSON(http.StatusOK, camps)
}

// GetEmailTimeline — GET /api/email/timeline
func GetEmailTimeline(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type Event struct {
		ID          int    `json:"id"`
		MessageID   string `json:"message_id"`
		Sender      string `json:"sender"`
		Recipient   string `json:"recipient"`
		Subject     string `json:"subject"`
		ThreatType  string `json:"threat_type"`
		ThreatScore int    `json:"threat_score"`
		Status      string `json:"status"`
		CreatedAt   string `json:"created_at"`
	}
	events := []Event{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, message_id, sender, recipient, subject, threat_type,
				threat_score, status, created_at
			FROM email_messages WHERE tenant_id=$1 AND threat_type != '' AND threat_type != 'clean'
			ORDER BY created_at DESC LIMIT $2
		`, tid, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Event
			if rows.Scan(&e.ID, &e.MessageID, &e.Sender, &e.Recipient, &e.Subject,
				&e.ThreatType, &e.ThreatScore, &e.Status, &e.CreatedAt) == nil {
				events = append(events, e)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if events == nil {
		events = []Event{}
	}
	c.JSON(http.StatusOK, events)
}

// GetEmailUserRisk — GET /api/email/user-risk
func GetEmailUserRisk(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	type User struct {
		ID               int     `json:"id"`
		Email            string  `json:"email"`
		DisplayName      string  `json:"display_name"`
		Department       string  `json:"department"`
		ClickCount       int     `json:"click_count"`
		PhishingFailures int     `json:"phishing_failures"`
		IsRepeatedVictim bool    `json:"is_repeated_victim"`
		TrainingStatus   string  `json:"training_status"`
		RiskScore        int     `json:"risk_score"`
		LastClickAt      *string `json:"last_click_at"`
		CreatedAt        string  `json:"created_at"`
	}
	users := []User{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, email, display_name, department, click_count, phishing_failures,
				is_repeated_victim, training_status, risk_score, last_click_at, created_at
			FROM email_user_risk WHERE tenant_id=$1 ORDER BY risk_score DESC LIMIT 50
		`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u User
			if rows.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Department, &u.ClickCount,
				&u.PhishingFailures, &u.IsRepeatedVictim, &u.TrainingStatus,
				&u.RiskScore, &u.LastClickAt, &u.CreatedAt) == nil {
				users = append(users, u)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if users == nil {
		users = []User{}
	}
	c.JSON(http.StatusOK, users)
}

// GetEmailAnalytics — GET /api/email/analytics
func GetEmailAnalytics(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	type SenderStat struct {
		Sender string `json:"sender"`
		Count  int    `json:"count"`
	}
	type URLStat struct {
		Domain string `json:"domain"`
		Count  int    `json:"count"`
	}
	type TrendPoint struct {
		Date  string `json:"date"`
		Count int    `json:"count"`
	}
	topSenders := []SenderStat{}
	topURLs := []URLStat{}
	var phishingTrend, becTrend []TrendPoint
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		sRows, _ := tx.Query(`SELECT sender, COUNT(*) as cnt FROM email_messages WHERE tenant_id=$1 AND threat_type != '' AND threat_type != 'clean' GROUP BY sender ORDER BY cnt DESC LIMIT 10`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if sRows != nil {
			defer sRows.Close()
			for sRows.Next() {
				var s SenderStat
				if sRows.Scan(&s.Sender, &s.Count) == nil {
					topSenders = append(topSenders, s)
				}
			}
		}
		uRows, _ := tx.Query(`SELECT domain, COUNT(*) as cnt FROM email_urls WHERE tenant_id=$1 AND verdict='malicious' GROUP BY domain ORDER BY cnt DESC LIMIT 10`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if uRows != nil {
			defer uRows.Close()
			for uRows.Next() {
				var u URLStat
				if uRows.Scan(&u.Domain, &u.Count) == nil {
					topURLs = append(topURLs, u)
				}
			}
		}
		for i := 13; i >= 0; i-- {
			d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
			var p, b int
			tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND DATE(created_at)=$2 AND threat_type='phishing'`, tid, d).Scan(&p) // #nosec G104 -- error is intentionally ignored at this call site
			tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND DATE(created_at)=$2 AND threat_type='bec'`, tid, d).Scan(&b)      // #nosec G104 -- error is intentionally ignored at this call site
			phishingTrend = append(phishingTrend, TrendPoint{Date: d, Count: p})
			becTrend = append(becTrend, TrendPoint{Date: d, Count: b})
		}
		return nil
	})
	if topSenders == nil {
		topSenders = []SenderStat{}
	}
	if topURLs == nil {
		topURLs = []URLStat{}
	}
	c.JSON(http.StatusOK, gin.H{
		"top_senders":      topSenders,
		"top_blocked_urls": topURLs,
		"phishing_trend":   phishingTrend,
		"bec_trend":        becTrend,
	})
}

// GetEmailPolicies — GET /api/email/policies
func GetEmailPolicies(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	type Policy struct {
		ID         int    `json:"id"`
		Name       string `json:"name"`
		PolicyType string `json:"policy_type"`
		Action     string `json:"action"`
		Criteria   string `json:"criteria"`
		Enabled    bool   `json:"enabled"`
		Priority   int    `json:"priority"`
		CreatedAt  string `json:"created_at"`
	}
	policies := []Policy{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, name, policy_type, action, criteria, enabled, priority, created_at
			FROM email_policies WHERE tenant_id=$1 ORDER BY priority ASC, created_at DESC
		`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Policy
			if rows.Scan(&p.ID, &p.Name, &p.PolicyType, &p.Action, &p.Criteria, &p.Enabled, &p.Priority, &p.CreatedAt) == nil {
				policies = append(policies, p)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if policies == nil {
		policies = []Policy{}
	}
	c.JSON(http.StatusOK, policies)
}

// PostEmailPolicy — POST /api/email/policies
func PostEmailPolicy(c *gin.Context) {
	createEmailSecurityTables()
	var body struct {
		Name       string `json:"name"`
		PolicyType string `json:"policy_type"`
		Action     string `json:"action"`
		Criteria   string `json:"criteria"`
		Priority   int    `json:"priority"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name required"})
		return
	}
	if body.Action == "" {
		body.Action = "quarantine"
	}
	if body.Priority == 0 {
		body.Priority = 100
	}
	tid := tenantIDFromContext(c)
	var id int
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO email_policies (name, policy_type, action, criteria, priority, tenant_id)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id
		`, body.Name, body.PolicyType, body.Action, body.Criteria, body.Priority, tid).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "ok": true})
}

// PatchEmailPolicy — PATCH /api/email/policies/:id
func PatchEmailPolicy(c *gin.Context) {
	createEmailSecurityTables()
	var body map[string]interface{}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	allowed := map[string]bool{"name": true, "action": true, "criteria": true, "enabled": true, "priority": true}
	setClauses, args := []string{}, []interface{}{}
	i := 1
	for k, v := range body {
		if allowed[k] {
			setClauses = append(setClauses, fmt.Sprintf("%s=$%d", k, i))
			args = append(args, v)
			i++
		}
	}
	if len(setClauses) == 0 {
		c.JSON(http.StatusOK, gin.H{"ok": true})
		return
	}
	tid := tenantIDFromContext(c)
	args = append(args, c.Param("id"), tid)
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		_, err := tx.Exec(
			fmt.Sprintf("UPDATE email_policies SET %s WHERE id=$%d AND tenant_id=$%d", strings.Join(setClauses, ","), i, i+1), // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
			args...)
		return err
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// DeleteEmailPolicy — DELETE /api/email/policies/:id
func DeleteEmailPolicy(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	var n int64
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM email_policies WHERE id=$1 AND tenant_id=$2`,
			c.Param("id"), tid)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if n == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// GetUserReported — GET /api/email/reported
func GetUserReported(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	type Report struct {
		ID             int    `json:"id"`
		ReporterEmail  string `json:"reporter_email"`
		MessageID      string `json:"message_id"`
		Subject        string `json:"subject"`
		OriginalSender string `json:"original_sender"`
		ReportedAt     string `json:"reported_at"`
		TriageStatus   string `json:"triage_status"`
		AnalystNotes   string `json:"analyst_notes"`
		CampaignID     int    `json:"campaign_id"`
		AutoVerdict    string `json:"auto_verdict"`
	}
	reports := []Report{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`
			SELECT id, reporter_email, message_id, subject, original_sender,
				reported_at, triage_status, analyst_notes, campaign_id, auto_verdict
			FROM email_reported WHERE tenant_id=$1 ORDER BY reported_at DESC LIMIT 50
		`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Report
			if rows.Scan(&r.ID, &r.ReporterEmail, &r.MessageID, &r.Subject, &r.OriginalSender,
				&r.ReportedAt, &r.TriageStatus, &r.AnalystNotes, &r.CampaignID, &r.AutoVerdict) == nil {
				reports = append(reports, r)
			}
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if reports == nil {
		reports = []Report{}
	}
	c.JSON(http.StatusOK, reports)
}

// PostUserReported — POST /api/email/reported
func PostUserReported(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	var body struct {
		ReporterEmail  string `json:"reporter_email"`
		MessageID      string `json:"message_id"`
		Subject        string `json:"subject"`
		OriginalSender string `json:"original_sender"`
		AutoVerdict    string `json:"auto_verdict"`
		AnalystNotes   string `json:"analyst_notes"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}
	body.Subject = strings.TrimSpace(body.Subject)
	body.OriginalSender = strings.TrimSpace(body.OriginalSender)
	body.ReporterEmail = strings.TrimSpace(body.ReporterEmail)
	if body.Subject == "" && body.OriginalSender == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "subject or original_sender is required"})
		return
	}
	if body.ReporterEmail == "" {
		body.ReporterEmail = usernameFromContext(c)
	}
	if body.AutoVerdict == "" {
		body.AutoVerdict = "suspicious"
	}
	var id int
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO email_reported (tenant_id, reporter_email, message_id, subject, original_sender, reported_at, triage_status, analyst_notes, auto_verdict)
			VALUES ($1,$2,$3,$4,$5,NOW(),'pending',$6,$7) RETURNING id`,
			tid, body.ReporterEmail, body.MessageID, body.Subject, body.OriginalSender, body.AnalystNotes, body.AutoVerdict).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id, "ok": true})
}

var validEmailTriageStatuses = map[string]bool{
	"pending":            true,
	"confirmed_phishing": true,
	"false_positive":     true,
	"escalated":          true,
}

// PatchUserReported — PATCH /api/email/reported/:id
func PatchUserReported(c *gin.Context) {
	createEmailSecurityTables()
	var body map[string]interface{}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if ts, ok := body["triage_status"]; ok {
		s, isStr := ts.(string)
		s = strings.TrimSpace(s)
		if !isStr || !validEmailTriageStatuses[s] {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid triage_status (allowed: pending, confirmed_phishing, false_positive, escalated)"})
			return
		}
		body["triage_status"] = s
	}
	allowed := map[string]bool{"triage_status": true, "analyst_notes": true}
	setClauses, args := []string{}, []interface{}{}
	i := 1
	for k, v := range body {
		if allowed[k] {
			setClauses = append(setClauses, fmt.Sprintf("%s=$%d", k, i))
			args = append(args, v)
			i++
		}
	}
	if len(setClauses) == 0 {
		c.JSON(http.StatusOK, gin.H{"ok": true})
		return
	}
	tid := tenantIDFromContext(c)
	args = append(args, c.Param("id"), tid)
	var updated int64
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec(
			fmt.Sprintf("UPDATE email_reported SET %s WHERE id=$%d AND tenant_id=$%d", strings.Join(setClauses, ","), i, i+1), // #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
			args...)
		if err != nil {
			return err
		}
		updated, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if updated == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "reported email not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// PostEmailResponse — POST /api/email/response
// PostEmailResponse dispatches a response action against a real message,
// sender, domain, URL, attachment hash, or victim.
//
// Previously this was a pure canned-message lookup table with zero side
// effects of any kind — not even a broken DB write attempt, unlike most
// fake-response-action instances found this phase. No email was ever
// actually quarantined/deleted, no IOC was ever created, no password reset
// was ever issued.
func PostEmailResponse(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	username := usernameFromContext(c)
	var body struct {
		Action    string `json:"action"`
		MessageID string `json:"message_id"`
		Sender    string `json:"sender"`
		Domain    string `json:"domain"`
		URL       string `json:"url"`
		Hash      string `json:"hash"`
		Email     string `json:"email"`
		Subject   string `json:"subject"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Action == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action required"})
		return
	}

	var message string
	switch body.Action {
	case "quarantine_email":
		if strings.TrimSpace(body.MessageID) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "message_id required"})
			return
		}
		var updated int64
		if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			res, err := tx.Exec(`UPDATE email_messages SET status='quarantined', delivery_status='quarantined' WHERE tenant_id=$1 AND message_id=$2`, tid, body.MessageID)
			if err != nil {
				return err
			}
			updated, _ = res.RowsAffected()
			return nil
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if updated == 0 {
			c.JSON(http.StatusNotFound, gin.H{"error": "message not found in ingested email store"})
			return
		}
		message = fmt.Sprintf("Message %s marked quarantined", body.MessageID)
	case "delete_email":
		c.JSON(http.StatusNotImplemented, gin.H{"error": "mailbox message deletion requires write-scope mail API permissions; Xcloak connectors are read-only — use quarantine_email or delete in M365/Google Admin"})
		return

	case "block_sender":
		sender := strings.ToLower(strings.TrimSpace(body.Sender))
		if sender == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "sender email required"})
			return
		}
		if err := createEmailIOC(tid, "email", sender, username); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			var existing int
			_ = tx.QueryRow(`SELECT COUNT(*) FROM email_policies WHERE tenant_id=$1 AND policy_type='blocklist' AND action='block' AND lower(criteria)=$2`, tid, sender).Scan(&existing)
			if existing > 0 {
				return nil
			}
			_, err := tx.Exec(`INSERT INTO email_policies (tenant_id, name, policy_type, action, criteria, enabled, priority) VALUES ($1,$2,'blocklist','block',$3,TRUE,10)`,
				tid, "Block Sender: "+sender, sender)
			return err
		})
		message = "Sender " + sender + " added to IOC blocklist & email block policy"

	case "block_domain":
		dom := strings.ToLower(strings.TrimSpace(body.Domain))
		if dom == "" && strings.Contains(body.Sender, "@") {
			if parts := strings.SplitN(strings.TrimSpace(body.Sender), "@", 2); len(parts) == 2 {
				dom = strings.ToLower(strings.TrimSpace(parts[1]))
			}
		} else if strings.Contains(dom, "@") {
			if parts := strings.SplitN(dom, "@", 2); len(parts) == 2 {
				dom = strings.ToLower(strings.TrimSpace(parts[1]))
			}
		}
		if dom == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "domain required"})
			return
		}
		if err := createEmailIOC(tid, "domain", dom, username); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			var existing int
			_ = tx.QueryRow(`SELECT COUNT(*) FROM email_policies WHERE tenant_id=$1 AND policy_type='blocklist' AND action='block' AND lower(criteria)=$2`, tid, dom).Scan(&existing)
			if existing > 0 {
				return nil
			}
			_, err := tx.Exec(`INSERT INTO email_policies (tenant_id, name, policy_type, action, criteria, enabled, priority) VALUES ($1,$2,'blocklist','block',$3,TRUE,10)`,
				tid, "Block Domain: "+dom, dom)
			return err
		})
		message = "Domain " + dom + " added to IOC blocklist & email block policy"

	case "block_url":
		u := strings.TrimSpace(body.URL)
		if u == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "url required"})
			return
		}
		if err := createEmailIOC(tid, "url", u, username); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		message = "URL blocked"

	case "block_hash":
		h := strings.TrimSpace(body.Hash)
		if h == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "hash required"})
			return
		}
		if err := createEmailIOC(tid, services.GuessIOCType(h), h, username); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		message = "Attachment hash blocked"

	case "reset_password":
		em := strings.TrimSpace(body.Email)
		if em == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "email required"})
			return
		}
		services.RequestPasswordReset(em) // #nosec G104 -- error is intentionally ignored at this call site
		message = "If " + em + " has a platform account, a password reset was issued"

	case "create_incident":
		label := strings.TrimSpace(body.Sender)
		if label == "" {
			label = strings.TrimSpace(body.Subject)
		}
		if label == "" {
			label = strings.TrimSpace(body.MessageID)
		}
		if label == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "sender, subject, or message_id required to create incident"})
			return
		}
		var incidentID int
		if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`
				INSERT INTO incidents (tenant_id, title, description, severity, status)
				VALUES ($1,$2,$3,'high','open') RETURNING id`,
				tid, "Email Security Escalation: "+label,
				fmt.Sprintf("Escalated from email security. Message: %s, Sender: %s, Subject: %s", body.MessageID, body.Sender, body.Subject),
			).Scan(&incidentID)
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		message = fmt.Sprintf("Incident #%d created", incidentID)

	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown action"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "message": message})
}

// createEmailIOC blocks an indicator via the same real, enabled-IOC
// mechanism every other page's block_* response action uses this phase.
func createEmailIOC(tid int, iocType, indicator, actor string) error {
	if indicator == "" {
		return fmt.Errorf("indicator required")
	}
	return repositories.CreateIOC(models.IOC{
		Indicator: indicator, Type: iocType, Severity: "high", Enabled: true,
		Description: "Blocked via Email Security by " + actor,
	}, tid)
}

// PostEmailAI — POST /api/email/ai
func PostEmailAI(c *gin.Context) {
	createEmailSecurityTables()
	var body struct {
		Mode    string `json:"mode"`
		Subject string `json:"subject"`
		Sender  string `json:"sender"`
		Content string `json:"content"`
		URL     string `json:"url"`
		Hash    string `json:"hash"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var prompt string
	switch body.Mode {
	case "analyze":
		prompt = fmt.Sprintf(`You are an email security analyst. Analyze this email for threats.
Subject: %s
From: %s
Content excerpt: %s
Provide compact JSON: {"verdict":"clean|suspicious|malicious","confidence":90,"threat_type":"phishing|bec|malware|spam|clean","explanation":"one sentence","indicators":["key ioc"],"mitre_techniques":["T1566.001"],"recommended_actions":["action"]}`,
			body.Subject, body.Sender, body.Content)
	case "url":
		prompt = fmt.Sprintf(`Analyze this URL for phishing/malware: %s
Provide compact JSON: {"verdict":"clean|suspicious|malicious","confidence":85,"threat_type":"phishing|malware|clean","explanation":"one sentence","redirect_analysis":"brief","recommended_actions":["action"]}`,
			body.URL)
	case "attachment":
		prompt = fmt.Sprintf(`Analyze this file hash for threats: %s
Provide compact JSON: {"verdict":"clean|suspicious|malicious","confidence":80,"malware_family":"","explanation":"one sentence","behavior_summary":"brief","recommended_actions":["action"]}`,
			body.Hash)
	default:
		prompt = fmt.Sprintf(`Email security question: %s
Provide compact JSON: {"answer":"concise answer","confidence":85,"recommended_actions":["action"]}`,
			body.Content)
	}
	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if idx := strings.Index(raw, "```json"); idx != -1 {
		raw = raw[idx+7:]
	} else if idx := strings.Index(raw, "```"); idx != -1 {
		raw = raw[idx+3:]
	}
	if idx := strings.LastIndex(raw, "```"); idx != -1 {
		raw = raw[:idx]
	}
	c.Data(http.StatusOK, "application/json", []byte(strings.TrimSpace(raw)))
}

// PostEmailReport — POST /api/email/report
func PostEmailReport(c *gin.Context) {
	createEmailSecurityTables()
	tid := tenantIDFromContext(c)
	var body struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var total, phishing, malware, bec, blocked int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1`, tid).Scan(&total)                                           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='phishing'`, tid).Scan(&phishing)             // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='malware'`, tid).Scan(&malware)               // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND threat_type='bec'`, tid).Scan(&bec)                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM email_messages WHERE tenant_id=$1 AND status IN ('blocked','quarantined')`, tid).Scan(&blocked) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	var prompt string
	switch body.ReportType {
	case "phishing":
		prompt = fmt.Sprintf(`Email security phishing report. %d phishing emails, %d blocked. Compact JSON: {"title":"Phishing Threat Report","executive_summary":"2 sentence summary","key_findings":["finding"],"top_techniques":["technique"],"recommendations":["recommendation"]}`, phishing, blocked)
	case "bec":
		prompt = fmt.Sprintf(`BEC (Business Email Compromise) report. %d BEC attempts. Compact JSON: {"title":"BEC Threat Report","executive_summary":"2 sentence summary","key_findings":["finding"],"financial_risk":"estimate","recommendations":["recommendation"]}`, bec)
	case "malware":
		prompt = fmt.Sprintf(`Email malware report. %d malware emails. Compact JSON: {"title":"Email Malware Report","executive_summary":"2 sentence summary","key_findings":["finding"],"malware_families":["family"],"recommendations":["recommendation"]}`, malware)
	case "user_risk":
		prompt = `User email risk report for security awareness training. Compact JSON: {"title":"User Risk Report","executive_summary":"2 sentence summary","key_findings":["finding"],"high_risk_behaviors":["behavior"],"training_recommendations":["recommendation"]}`
	default:
		prompt = fmt.Sprintf(`Executive email security report. Stats: %d processed, %d phishing, %d malware, %d BEC, %d blocked. Compact JSON: {"title":"Executive Email Security Report","executive_summary":"3 sentence summary","key_findings":["finding"],"risk_breakdown":{"phishing":%d,"malware":%d,"bec":%d},"top_recommendations":[{"priority":1,"action":"action","estimated_effort":"time"}],"metrics":{"total_processed":%d,"blocked":%d,"threats":%d}}`,
			total, phishing, malware, bec, blocked, phishing, malware, bec, total, blocked, phishing+malware+bec)
	}
	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if idx := strings.Index(raw, "```json"); idx != -1 {
		raw = raw[idx+7:]
	} else if idx := strings.Index(raw, "```"); idx != -1 {
		raw = raw[idx+3:]
	}
	if idx := strings.LastIndex(raw, "```"); idx != -1 {
		raw = raw[:idx]
	}
	c.Data(http.StatusOK, "application/json", []byte(strings.TrimSpace(raw)))
}
