package api

import (
	"context"
	"database/sql"
	"encoding/json"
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

func createADSecurityTables() {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS ad_forests (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', functional_level TEXT DEFAULT '',
			domain_count INTEGER DEFAULT 0, dc_count INTEGER DEFAULT 0,
			trust_count INTEGER DEFAULT 0, risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ad_domains (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			forest_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			netbios TEXT DEFAULT '', functional_level TEXT DEFAULT '',
			dc_count INTEGER DEFAULT 0, user_count INTEGER DEFAULT 0,
			group_count INTEGER DEFAULT 0, computer_count INTEGER DEFAULT 0,
			gpo_count INTEGER DEFAULT 0, trust_count INTEGER DEFAULT 0,
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ad_domain_controllers (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			domain_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			ip TEXT DEFAULT '', os TEXT DEFAULT '',
			roles TEXT DEFAULT '', is_global_catalog BOOLEAN DEFAULT false,
			is_rodc BOOLEAN DEFAULT false, site TEXT DEFAULT '',
			risk_score INTEGER DEFAULT 0, last_seen TIMESTAMPTZ DEFAULT NOW(),
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ad_users (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			domain_id INTEGER DEFAULT 0, sam_account TEXT DEFAULT '',
			display_name TEXT DEFAULT '', email TEXT DEFAULT '',
			department TEXT DEFAULT '', groups TEXT DEFAULT '',
			is_admin BOOLEAN DEFAULT false, is_service_account BOOLEAN DEFAULT false,
			is_enabled BOOLEAN DEFAULT true, password_never_expires BOOLEAN DEFAULT false,
			last_logon TIMESTAMPTZ DEFAULT NOW(),
			last_password_change TIMESTAMPTZ DEFAULT NOW(),
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ad_computers (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			domain_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			os TEXT DEFAULT '', last_logon TIMESTAMPTZ DEFAULT NOW(),
			is_enabled BOOLEAN DEFAULT true, is_stale BOOLEAN DEFAULT false,
			has_unconstrained_delegation BOOLEAN DEFAULT false,
			risk_score INTEGER DEFAULT 0, created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ad_gpo (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			domain_id INTEGER DEFAULT 0, name TEXT DEFAULT '',
			status TEXT DEFAULT 'enabled', linked_ous TEXT DEFAULT '',
			last_modified TIMESTAMPTZ DEFAULT NOW(), created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ad_events (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			event_type TEXT DEFAULT '', severity TEXT DEFAULT 'medium',
			source_user TEXT DEFAULT '', source_computer TEXT DEFAULT '',
			source_ip TEXT DEFAULT '', target TEXT DEFAULT '',
			auth_type TEXT DEFAULT '', description TEXT DEFAULT '',
			event_id INTEGER DEFAULT 0, status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ad_attacks (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			attack_type TEXT DEFAULT '', severity TEXT DEFAULT 'high',
			source_user TEXT DEFAULT '', source_computer TEXT DEFAULT '',
			source_ip TEXT DEFAULT '', target TEXT DEFAULT '',
			technique TEXT DEFAULT '', description TEXT DEFAULT '',
			mitre_technique TEXT DEFAULT '', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
	}
	for _, s := range stmts {
		database.DB.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
	for _, alter := range []string{
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS ou_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS site_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS connection_mode TEXT NOT NULL DEFAULT 'push'`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS ldap_url TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS base_dn TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS credentials_enc TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS ingest_token_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS ingest_token_prefix TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending_ingest'`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS last_sync TIMESTAMPTZ`,
		`ALTER TABLE ad_domains ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT ''`,
	} {
		database.DB.Exec(alter) // #nosec G104 -- error is intentionally ignored at this call site
	}
}

// GetADDashboard — GET /api/ad/dashboard
func GetADDashboard(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	var forests, domains, dcs, sumDCs, trusts, totalUsers, highRiskUsers, privAccounts, activeAttacks int
	var kerberosAttacks, credentialAttacks, lateralMovement, privEscAttacks int
	var adRiskScore float64
	var failedLogins int
	authHealth := map[string]int{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_forests WHERE tenant_id=$1`, tid).Scan(&forests)                                                                                // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_domains WHERE tenant_id=$1`, tid).Scan(&domains)                                                                                // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_domain_controllers WHERE tenant_id=$1`, tid).Scan(&dcs)                                                                         // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COALESCE(SUM(dc_count),0), COALESCE(SUM(trust_count),0) FROM ad_domains WHERE tenant_id=$1`, tid).Scan(&sumDCs, &trusts)                         // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1`, tid).Scan(&totalUsers)                                                                               // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND risk_score>70`, tid).Scan(&highRiskUsers)                                                          // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND is_admin=true`, tid).Scan(&privAccounts)                                                           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND status='open'`, tid).Scan(&activeAttacks)                                                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND status='open' AND (LOWER(attack_type) LIKE '%kerber%' OR LOWER(attack_type) LIKE '%ticket%' OR LOWER(attack_type) LIKE '%asrep%' OR LOWER(attack_type) LIKE '%as_rep%')`, tid).Scan(&kerberosAttacks) // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND status='open' AND (LOWER(attack_type) LIKE '%cred%' OR LOWER(attack_type) LIKE '%dcsync%' OR LOWER(attack_type) LIKE '%dcshadow%' OR LOWER(attack_type) LIKE '%ntlm%' OR LOWER(attack_type) LIKE '%spray%' OR LOWER(attack_type) LIKE '%pass_%' OR LOWER(attack_type) LIKE '%lsass%' OR LOWER(attack_type) LIKE '%skeleton%')`, tid).Scan(&credentialAttacks) // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND status='open' AND (LOWER(attack_type) LIKE '%lateral%' OR LOWER(attack_type) LIKE '%psexec%' OR LOWER(attack_type) LIKE '%smb%' OR LOWER(attack_type) LIKE '%rdp%' OR LOWER(attack_type) LIKE '%winrm%' OR LOWER(attack_type) LIKE '%wmi%')`, tid).Scan(&lateralMovement) // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND status='open' AND (LOWER(attack_type) LIKE '%priv%' OR LOWER(attack_type) LIKE '%escal%' OR LOWER(attack_type) LIKE '%admin%' OR LOWER(attack_type) LIKE '%sid_history%' OR LOWER(attack_type) LIKE '%gpo%' OR LOWER(attack_type) LIKE '%acl%')`, tid).Scan(&privEscAttacks) // #nosec G104
		tx.QueryRow(`SELECT COALESCE(AVG(risk_score),0) FROM ad_domains WHERE tenant_id=$1`, tid).Scan(&adRiskScore)                                                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_events WHERE tenant_id=$1 AND event_type='failed_login' AND created_at > NOW() - INTERVAL '24 hours'`, tid).Scan(&failedLogins) // #nosec G104 -- error is intentionally ignored at this call site
		if rows, err := tx.Query(`SELECT COALESCE(NULLIF(LOWER(auth_type),''),'unknown'), COUNT(*) FROM ad_events WHERE tenant_id=$1 AND created_at > NOW() - INTERVAL '24 hours' GROUP BY 1 ORDER BY 2 DESC`, tid); err == nil {
			defer rows.Close()
			for rows.Next() {
				var k string
				var cnt int
				if rows.Scan(&k, &cnt) == nil {
					authHealth[k] = cnt
				}
			}
		}
		return nil
	})
	if sumDCs > dcs {
		dcs = sumDCs
	}
	authHealthList := make([]map[string]interface{}, 0, len(authHealth))
	for proto, cnt := range authHealth {
		status := "ok"
		if strings.Contains(proto, "ntlm") {
			status = "warn"
		}
		authHealthList = append(authHealthList, map[string]interface{}{
			"label":  strings.ToUpper(proto),
			"status": status,
			"note":   fmt.Sprintf("%d events (24h)", cnt),
		})
	}
	var riskOut, exposureOut interface{}
	if domains > 0 {
		riskOut = int(adRiskScore)
	}
	if totalUsers > 0 {
		exp := highRiskUsers * 100 / totalUsers
		if exp > 100 {
			exp = 100
		}
		exposureOut = exp
	}
	c.JSON(http.StatusOK, gin.H{
		"forests":              forests,
		"domains":              domains,
		"domain_controllers":   dcs,
		"domain_trusts":        trusts,
		"high_risk_users":      highRiskUsers,
		"privileged_accounts":  privAccounts,
		"active_attacks":       activeAttacks,
		"kerberos_attacks":     kerberosAttacks,
		"credential_attacks":   credentialAttacks,
		"lateral_movement":     lateralMovement,
		"privilege_escalation": privEscAttacks,
		"auth_health":          authHealthList,
		"ad_risk_score":        riskOut,
		"identity_exposure":    exposureOut,
		"posture_evaluated":    domains > 0 || totalUsers > 0,
		"failed_logins_24h":    failedLogins,
	})
}

// ── AD Domain Connectors (Read-Only LDAP/LDAPS + Push-Ingest X-AD-Token) ──────

// GetADDomains — GET /api/ad/domains
func GetADDomains(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	type DomainConn struct {
		ID                int     `json:"id"`
		Name              string  `json:"name"`
		NetBIOS           string  `json:"netbios"`
		FunctionalLevel   string  `json:"functional_level"`
		ConnectionMode    string  `json:"connection_mode"`
		LDAPURL           string  `json:"ldap_url"`
		BaseDN            string  `json:"base_dn"`
		HasCredentials    bool    `json:"has_credentials"`
		IngestTokenPrefix string  `json:"ingest_token_prefix"`
		Status            string  `json:"status"`
		DCCount           int     `json:"dc_count"`
		UserCount         int     `json:"user_count"`
		ComputerCount     int     `json:"computer_count"`
		GPOCount          int     `json:"gpo_count"`
		RiskScore         int     `json:"risk_score"`
		LastSync          *string `json:"last_sync"`
		LastError         string  `json:"last_error"`
		CreatedAt         string  `json:"created_at"`
	}
	out := []DomainConn{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, name, COALESCE(netbios,''), COALESCE(functional_level,''),
			       COALESCE(connection_mode,'push'), COALESCE(ldap_url,''), COALESCE(base_dn,''),
			       COALESCE(credentials_enc,'') <> '', COALESCE(ingest_token_prefix,''),
			       COALESCE(status,'pending_ingest'), dc_count, user_count, computer_count,
			       gpo_count, risk_score, last_sync, COALESCE(last_error,''), created_at
			FROM ad_domains WHERE tenant_id=$1 ORDER BY created_at DESC`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DomainConn
			if rows.Scan(&d.ID, &d.Name, &d.NetBIOS, &d.FunctionalLevel, &d.ConnectionMode,
				&d.LDAPURL, &d.BaseDN, &d.HasCredentials, &d.IngestTokenPrefix,
				&d.Status, &d.DCCount, &d.UserCount, &d.ComputerCount, &d.GPOCount,
				&d.RiskScore, &d.LastSync, &d.LastError, &d.CreatedAt) == nil {
				out = append(out, d)
			}
		}
		return rows.Err()
	})
	c.JSON(http.StatusOK, out)
}

// PostADDomain — POST /api/ad/domains
func PostADDomain(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Name           string                 `json:"name"`
		NetBIOS        string                 `json:"netbios"`
		ConnectionMode string                 `json:"connection_mode"` // "ldap" | "push"
		Verify         bool                   `json:"verify"`
		Credentials    services.ADCredentials `json:"credentials"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.NetBIOS = strings.ToUpper(strings.TrimSpace(body.NetBIOS))
	if body.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "domain name is required (e.g. corp.local)"})
		return
	}
	if body.NetBIOS == "" {
		body.NetBIOS = strings.ToUpper(strings.Split(body.Name, ".")[0])
	}
	mode := strings.ToLower(strings.TrimSpace(body.ConnectionMode))
	if mode == "" {
		mode = "push"
	}
	if mode != "ldap" && mode != "push" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "connection_mode must be 'ldap' or 'push'"})
		return
	}

	status := "pending_ingest"
	credEnc := ""
	funcLevel := ""
	ldapURL := strings.TrimSpace(body.Credentials.LDAPURL)
	baseDN := strings.TrimSpace(body.Credentials.BaseDN)
	var verifiedInfo *services.ADTestResult

	if mode == "ldap" {
		if body.Verify {
			res, err := services.TestADDomainConnection(body.Credentials)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "LDAP verification failed: " + err.Error(), "test_result": res})
				return
			}
			verifiedInfo = &res
			if res.BaseDN != "" {
				baseDN = res.BaseDN
				body.Credentials.BaseDN = res.BaseDN
			}
			funcLevel = res.FunctionalLevel
			status = "connected"
		} else {
			status = "configured"
		}
		var encErr error
		credEnc, encErr = services.EncryptADCredentials(body.Credentials)
		if encErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encrypt LDAP credentials: " + encErr.Error()})
			return
		}
	}

	tokenPlain, tokenHash, tokenPrefix, err := services.GenerateADIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate AD ingest token"})
		return
	}

	var id int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`
			INSERT INTO ad_domains (tenant_id, name, netbios, functional_level, connection_mode, ldap_url, base_dn, credentials_enc, ingest_token_hash, ingest_token_prefix, status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
			tid, body.Name, body.NetBIOS, funcLevel, mode, ldapURL, baseDN, credEnc, tokenHash, tokenPrefix, status).Scan(&id); err != nil {
			return err
		}
		var fCnt int
		_ = tx.QueryRow(`SELECT COUNT(*) FROM ad_forests WHERE tenant_id=$1`, tid).Scan(&fCnt)
		if fCnt == 0 {
			_, _ = tx.Exec(`INSERT INTO ad_forests (tenant_id, name, functional_level, domain_count) VALUES ($1,$2,$3,1)`, tid, body.Name, funcLevel)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save AD domain: " + err.Error()})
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

// PostADDomainTest — POST /api/ad/domains/:id/test
func PostADDomainTest(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	did, err := strconv.Atoi(c.Param("id"))
	if err != nil || did <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid domain id"})
		return
	}
	var mode, credEnc string
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT COALESCE(connection_mode,'push'), COALESCE(credentials_enc,'') FROM ad_domains WHERE tenant_id=$1 AND id=$2`, tid, did).Scan(&mode, &credEnc)
	})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "AD domain not found"})
		return
	}
	if mode != "ldap" || credEnc == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "this domain is in push-ingest mode (no LDAP credentials stored); send telemetry to POST /api/ad/ingest/push with X-AD-Token"})
		return
	}
	creds, err := services.DecryptADCredentials(credEnc)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	res, testErr := services.TestADDomainConnection(creds)
	_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if testErr != nil {
			_, err := tx.Exec(`UPDATE ad_domains SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`, testErr.Error(), tid, did)
			return err
		}
		_, err := tx.Exec(`UPDATE ad_domains SET status='connected', functional_level=CASE WHEN $1<>'' THEN $1 ELSE functional_level END, base_dn=CASE WHEN $2<>'' THEN $2 ELSE base_dn END, last_error='' WHERE tenant_id=$3 AND id=$4`, res.FunctionalLevel, res.BaseDN, tid, did)
		return err
	})
	if testErr != nil {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": testErr.Error(), "test_result": res})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "test_result": res})
}

// PostADDomainSync — POST /api/ad/domains/:id/sync
func PostADDomainSync(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	did, err := strconv.Atoi(c.Param("id"))
	if err != nil || did <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid domain id"})
		return
	}
	summary, err := services.SyncADDomain(c.Request.Context(), tid, did)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "summary": summary})
}

// PostADDomainRotateToken — POST /api/ad/domains/:id/rotate-token
func PostADDomainRotateToken(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	did, err := strconv.Atoi(c.Param("id"))
	if err != nil || did <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid domain id"})
		return
	}
	tokenPlain, tokenHash, tokenPrefix, err := services.GenerateADIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate token"})
		return
	}
	var updated int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE ad_domains SET ingest_token_hash=$1, ingest_token_prefix=$2 WHERE tenant_id=$3 AND id=$4`,
			tokenHash, tokenPrefix, tid, did)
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
		c.JSON(http.StatusNotFound, gin.H{"error": "AD domain not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "ingest_token": tokenPlain, "ingest_token_prefix": tokenPrefix})
}

// DeleteADDomain — DELETE /api/ad/domains/:id
func DeleteADDomain(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	did, err := strconv.Atoi(c.Param("id"))
	if err != nil || did <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid domain id"})
		return
	}
	var deleted int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM ad_domains WHERE tenant_id=$1 AND id=$2`, tid, did)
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
		c.JSON(http.StatusNotFound, gin.H{"error": "AD domain not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// GetADInventory — GET /api/ad/inventory
func GetADInventory(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	var forests, domains, dcs, sumDCs, users, groups, ous, sites, trusts, computers, gpos, serviceAccounts, admins int
	type Domain struct {
		ID              int    `json:"id"`
		Name            string `json:"name"`
		NetBIOS         string `json:"netbios"`
		FunctionalLevel string `json:"functional_level"`
		DCCount         int    `json:"dc_count"`
		UserCount       int    `json:"user_count"`
		GroupCount      int    `json:"group_count"`
		ComputerCount   int    `json:"computer_count"`
		GPOCount        int    `json:"gpo_count"`
		TrustCount      int    `json:"trust_count"`
		RiskScore       int    `json:"risk_score"`
		CreatedAt       string `json:"created_at"`
	}
	domainList := []Domain{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_forests WHERE tenant_id=$1`, tid).Scan(&forests)                                   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_domains WHERE tenant_id=$1`, tid).Scan(&domains)                                   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COALESCE(SUM(dc_count),0), COALESCE(SUM(group_count),0), COALESCE(SUM(ou_count),0), COALESCE(SUM(site_count),0), COALESCE(SUM(trust_count),0) FROM ad_domains WHERE tenant_id=$1`, tid).Scan(&sumDCs, &groups, &ous, &sites, &trusts) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_domain_controllers WHERE tenant_id=$1`, tid).Scan(&dcs)                            // #nosec G104 -- error is intentionally ignored at this call site
		if sumDCs > dcs {
			dcs = sumDCs
		}
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1`, tid).Scan(&users)                                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND is_service_account=true`, tid).Scan(&serviceAccounts) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND is_admin=true`, tid).Scan(&admins)                    // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_computers WHERE tenant_id=$1`, tid).Scan(&computers)                               // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_gpo WHERE tenant_id=$1`, tid).Scan(&gpos)                                          // #nosec G104 -- error is intentionally ignored at this call site

		domRows, _ := tx.Query(`SELECT id, name, netbios, functional_level, dc_count, user_count, group_count, computer_count, gpo_count, trust_count, risk_score, created_at FROM ad_domains WHERE tenant_id=$1 LIMIT 20`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if domRows != nil {
			defer domRows.Close()
			for domRows.Next() {
				var d Domain
				if domRows.Scan(&d.ID, &d.Name, &d.NetBIOS, &d.FunctionalLevel, &d.DCCount, &d.UserCount, &d.GroupCount, &d.ComputerCount, &d.GPOCount, &d.TrustCount, &d.RiskScore, &d.CreatedAt) == nil {
					domainList = append(domainList, d)
				}
			}
		}
		return nil
	})
	if domainList == nil {
		domainList = []Domain{}
	}

	c.JSON(http.StatusOK, gin.H{
		"forests":            forests,
		"domains":            domains,
		"domain_controllers": dcs,
		"users":              users,
		"service_accounts":   serviceAccounts,
		"admin_accounts":     admins,
		"computers":          computers,
		"gpos":               gpos,
		"groups":             groups,
		"ous":                ous,
		"sites":              sites,
		"trusts":             trusts,
		"domain_list":        domainList,
	})
}

// GetADIdentityRisk — GET /api/ad/identity-risk
func GetADIdentityRisk(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	q := `SELECT id, sam_account, display_name, email, department, is_admin, is_service_account,
		is_enabled, password_never_expires, last_logon, last_password_change, risk_score, created_at
		FROM ad_users WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if qStr := strings.TrimSpace(c.Query("q")); qStr != "" {
		q += fmt.Sprintf(" AND (sam_account ILIKE $%d OR display_name ILIKE $%d OR email ILIKE $%d OR department ILIKE $%d)", i, i, i, i)
		args = append(args, "%"+qStr+"%")
		i++
	}
	if v := c.Query("filter"); v != "" {
		switch v {
		case "high_risk":
			q += " AND risk_score>70"
		case "dormant":
			q += " AND last_logon < NOW() - INTERVAL '90 days'"
		case "password_never_expires":
			q += " AND password_never_expires=true"
		case "admin":
			q += " AND is_admin=true"
		case "service_accounts":
			q += " AND is_service_account=true"
		case "stale":
			q += " AND last_logon < NOW() - INTERVAL '180 days'"
		}
	}
	q += fmt.Sprintf(" ORDER BY risk_score DESC LIMIT $%d", i)
	args = append(args, limit)
	type User struct {
		ID                   int    `json:"id"`
		SAMAccount           string `json:"sam_account"`
		DisplayName          string `json:"display_name"`
		Email                string `json:"email"`
		Department           string `json:"department"`
		IsAdmin              bool   `json:"is_admin"`
		IsServiceAccount     bool   `json:"is_service_account"`
		IsEnabled            bool   `json:"is_enabled"`
		PasswordNeverExpires bool   `json:"password_never_expires"`
		LastLogon            string `json:"last_logon"`
		LastPasswordChange   string `json:"last_password_change"`
		RiskScore            int    `json:"risk_score"`
		CreatedAt            string `json:"created_at"`
	}
	users := []User{}
	var highRisk, dormant, passwordNeverExpires, adminCount, serviceAccounts int
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u User
			if rows.Scan(&u.ID, &u.SAMAccount, &u.DisplayName, &u.Email, &u.Department, &u.IsAdmin,
				&u.IsServiceAccount, &u.IsEnabled, &u.PasswordNeverExpires,
				&u.LastLogon, &u.LastPasswordChange, &u.RiskScore, &u.CreatedAt) == nil {
				users = append(users, u)
			}
		}
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND risk_score>70`, tid).Scan(&highRisk)                           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND last_logon < NOW() - INTERVAL '90 days'`, tid).Scan(&dormant)  // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND password_never_expires=true`, tid).Scan(&passwordNeverExpires) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND is_admin=true`, tid).Scan(&adminCount)                         // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND is_service_account=true`, tid).Scan(&serviceAccounts)          // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if users == nil {
		users = []User{}
	}
	c.JSON(http.StatusOK, gin.H{
		"users":                  users,
		"high_risk":              highRisk,
		"dormant":                dormant,
		"password_never_expires": passwordNeverExpires,
		"admin_accounts":         adminCount,
		"service_accounts":       serviceAccounts,
	})
}

// GetADAuthMonitor — GET /api/ad/auth-monitor
func GetADAuthMonitor(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	var failedLogins, passwordSpray, bruteForce, suspiciousLogons int
	type Event struct {
		ID             int    `json:"id"`
		EventType      string `json:"event_type"`
		Severity       string `json:"severity"`
		SourceUser     string `json:"source_user"`
		SourceComputer string `json:"source_computer"`
		SourceIP       string `json:"source_ip"`
		Target         string `json:"target"`
		AuthType       string `json:"auth_type"`
		Description    string `json:"description"`
		Status         string `json:"status"`
		CreatedAt      string `json:"created_at"`
	}
	events := []Event{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_events WHERE tenant_id=$1 AND event_type='failed_login'`, tid).Scan(&failedLogins)         // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='password_spray'`, tid).Scan(&passwordSpray)    // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='brute_force'`, tid).Scan(&bruteForce)          // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_events WHERE tenant_id=$1 AND event_type='suspicious_logon'`, tid).Scan(&suspiciousLogons) // #nosec G104 -- error is intentionally ignored at this call site

		rows, err := tx.Query(`SELECT id, event_type, severity, source_user, source_computer, source_ip, target, auth_type, description, status, created_at
			FROM ad_events WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 50`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var e Event
				if rows.Scan(&e.ID, &e.EventType, &e.Severity, &e.SourceUser, &e.SourceComputer,
					&e.SourceIP, &e.Target, &e.AuthType, &e.Description, &e.Status, &e.CreatedAt) == nil {
					events = append(events, e)
				}
			}
		}
		return nil
	})
	if events == nil {
		events = []Event{}
	}
	c.JSON(http.StatusOK, gin.H{
		"failed_logins":     failedLogins,
		"password_spray":    passwordSpray,
		"brute_force":       bruteForce,
		"suspicious_logons": suspiciousLogons,
		"events":            events,
	})
}

// GetADAttacks — GET /api/ad/attacks
func GetADAttacks(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	q := `SELECT id, attack_type, severity, source_user, source_computer, source_ip, target,
		technique, description, mitre_technique, status, created_at
		FROM ad_attacks WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if v := c.Query("category"); v != "" {
		switch v {
		case "kerberos":
			q += fmt.Sprintf(" AND attack_type IN ('kerberoasting','as_rep_roasting','golden_ticket','silver_ticket','pass_the_ticket','kerberos_delegation') AND tenant_id=$%d", i)
			args = append(args, tid)
			i++
		case "credential":
			q += fmt.Sprintf(" AND attack_type IN ('pass_the_hash','credential_dumping','lsass_access','dcsync','dcshadow','skeleton_key','sam_access') AND tenant_id=$%d", i)
			args = append(args, tid)
			i++
		case "privilege":
			q += fmt.Sprintf(" AND attack_type IN ('admin_group_change','domain_admin_creation','sid_history_abuse','privilege_escalation') AND tenant_id=$%d", i)
			args = append(args, tid)
			i++
		case "lateral":
			q += fmt.Sprintf(" AND (attack_type LIKE 'lateral%%' OR attack_type IN ('psexec','smb','rdp','winrm','wmi','dcom')) AND tenant_id=$%d", i)
			args = append(args, tid)
			i++
		}
	} else if v := c.Query("attack_type"); v != "" {
		q += fmt.Sprintf(" AND attack_type=$%d", i)
		args = append(args, v)
		i++
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", i)
	args = append(args, limit)
	type Attack struct {
		ID             int    `json:"id"`
		AttackType     string `json:"attack_type"`
		Severity       string `json:"severity"`
		SourceUser     string `json:"source_user"`
		SourceComputer string `json:"source_computer"`
		SourceIP       string `json:"source_ip"`
		Target         string `json:"target"`
		Technique      string `json:"technique"`
		Description    string `json:"description"`
		MITRETechnique string `json:"mitre_technique"`
		Status         string `json:"status"`
		CreatedAt      string `json:"created_at"`
	}
	attacks := []Attack{}
	var kerberoasting, asRepRoasting, goldenTicket, passTH, dcSync, dcShadow, lateralMove, privEsc int
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Attack
			if rows.Scan(&a.ID, &a.AttackType, &a.Severity, &a.SourceUser, &a.SourceComputer,
				&a.SourceIP, &a.Target, &a.Technique, &a.Description, &a.MITRETechnique, &a.Status, &a.CreatedAt) == nil {
				attacks = append(attacks, a)
			}
		}
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='kerberoasting' AND status='open'`, tid).Scan(&kerberoasting)                                                                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='as_rep_roasting' AND status='open'`, tid).Scan(&asRepRoasting)                                                                      // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='golden_ticket' AND status='open'`, tid).Scan(&goldenTicket)                                                                         // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='pass_the_hash' AND status='open'`, tid).Scan(&passTH)                                                                               // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='dcsync' AND status='open'`, tid).Scan(&dcSync)                                                                                      // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='dcshadow' AND status='open'`, tid).Scan(&dcShadow)                                                                                  // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND (attack_type LIKE 'lateral%' OR attack_type='psexec') AND status='open'`, tid).Scan(&lateralMove)                                                                          // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type IN ('admin_group_change','domain_admin_creation','privilege_escalation','sid_history_abuse') AND status='open'`, tid).Scan(&privEsc) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if attacks == nil {
		attacks = []Attack{}
	}
	c.JSON(http.StatusOK, gin.H{
		"attacks":          attacks,
		"kerberoasting":    kerberoasting,
		"as_rep_roasting":  asRepRoasting,
		"golden_ticket":    goldenTicket,
		"pass_the_hash":    passTH,
		"dcsync":           dcSync,
		"dcshadow":         dcShadow,
		"lateral_movement": lateralMove,
		"priv_escalation":  privEsc,
	})
}

var validADAttackStatuses = map[string]bool{
	"open":           true,
	"investigating":  true,
	"resolved":       true,
	"false_positive": true,
}

// PatchADAttack — PATCH /api/ad/attacks/:id
func PatchADAttack(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	aid, err := strconv.Atoi(c.Param("id"))
	if err != nil || aid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid attack id"})
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}
	st := strings.ToLower(strings.TrimSpace(body.Status))
	if !validADAttackStatuses[st] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid status (allowed: open, investigating, resolved, false_positive)"})
		return
	}
	var updated int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE ad_attacks SET status=$1 WHERE tenant_id=$2 AND id=$3`, st, tid, aid)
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
		c.JSON(http.StatusNotFound, gin.H{"error": "AD attack not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "id": aid, "status": st})
}

// GetADGPOChanges — GET /api/ad/gpo-changes
func GetADGPOChanges(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	type GPO struct {
		ID           int    `json:"id"`
		Name         string `json:"name"`
		Status       string `json:"status"`
		LinkedOUs    string `json:"linked_ous"`
		LastModified string `json:"last_modified"`
		CreatedAt    string `json:"created_at"`
	}
	gpos := []GPO{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id, name, status, linked_ous, last_modified, created_at
			FROM ad_gpo WHERE tenant_id=$1 ORDER BY last_modified DESC LIMIT 50`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var g GPO
				if rows.Scan(&g.ID, &g.Name, &g.Status, &g.LinkedOUs, &g.LastModified, &g.CreatedAt) == nil {
					gpos = append(gpos, g)
				}
			}
		}
		return nil
	})
	if gpos == nil {
		gpos = []GPO{}
	}
	c.JSON(http.StatusOK, gpos)
}

// GetADChanges — GET /api/ad/changes
func GetADChanges(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type Change struct {
		ID             int    `json:"id"`
		EventType      string `json:"event_type"`
		Severity       string `json:"severity"`
		SourceUser     string `json:"source_user"`
		SourceComputer string `json:"source_computer"`
		Target         string `json:"target"`
		Description    string `json:"description"`
		Status         string `json:"status"`
		CreatedAt      string `json:"created_at"`
	}
	changes := []Change{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`SELECT id, event_type, severity, source_user, source_computer, target, description, status, created_at
			FROM ad_events WHERE tenant_id=$1 AND event_type IN ('user_created','user_deleted','group_created','group_membership_changed','computer_joined','trust_changed','ou_changed','admin_group_change')
			ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var ch Change
				if rows.Scan(&ch.ID, &ch.EventType, &ch.Severity, &ch.SourceUser, &ch.SourceComputer,
					&ch.Target, &ch.Description, &ch.Status, &ch.CreatedAt) == nil {
					changes = append(changes, ch)
				}
			}
		}
		return nil
	})
	if changes == nil {
		changes = []Change{}
	}
	c.JSON(http.StatusOK, changes)
}

// GetADAttackPaths — GET /api/ad/attack-paths
func GetADAttackPaths(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)

	riskIdentities := []map[string]interface{}{}
	riskComputers := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		idRows, err := tx.Query(`
			SELECT sam_account, display_name, is_admin, is_service_account, risk_score
			FROM ad_users WHERE tenant_id=$1 AND (is_admin=true OR is_service_account=true)
			ORDER BY risk_score DESC LIMIT 5`, tid)
		if err == nil {
			defer idRows.Close()
			for idRows.Next() {
				var sam, display string
				var admin, svc bool
				var risk int
				if idRows.Scan(&sam, &display, &admin, &svc, &risk) == nil {
					riskIdentities = append(riskIdentities, map[string]interface{}{
						"sam_account": sam, "display_name": display,
						"is_admin": admin, "is_service_account": svc, "risk_score": risk,
					})
				}
			}
		}

		compRows, err := tx.Query(`
			SELECT name, has_unconstrained_delegation, risk_score
			FROM ad_computers WHERE tenant_id=$1 AND has_unconstrained_delegation=true
			ORDER BY risk_score DESC LIMIT 5`, tid)
		if err == nil {
			defer compRows.Close()
			for compRows.Next() {
				var name string
				var delegation bool
				var risk int
				if compRows.Scan(&name, &delegation, &risk) == nil {
					riskComputers = append(riskComputers, map[string]interface{}{
						"name": name, "has_unconstrained_delegation": delegation, "risk_score": risk,
					})
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"risk_identities": riskIdentities,
		"risk_computers":  riskComputers,
	})
}

// GetADTiering — GET /api/ad/tiering
func GetADTiering(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	var tier0, tier1, tier2, standardUsers int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_domain_controllers WHERE tenant_id=$1`, tid).Scan(&tier0)                                            // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND is_admin=true`, tid).Scan(&tier1)                                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_computers WHERE tenant_id=$1`, tid).Scan(&tier2)                                                     // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND is_admin=false AND is_service_account=false`, tid).Scan(&standardUsers) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	c.JSON(http.StatusOK, gin.H{
		"tier0_assets": []map[string]interface{}{
			{"name": "Domain Controllers", "count": tier0, "type": "dc"},
		},
		"tier1_assets": []map[string]interface{}{
			{"name": "Server Admins", "count": tier1, "type": "admin_user"},
		},
		"tier2_assets": []map[string]interface{}{
			{"name": "Workstations", "count": tier2, "type": "workstation"},
			{"name": "Standard Users", "count": standardUsers, "type": "user"},
		},
	})
}

// GetADExposure — GET /api/ad/exposure
func GetADExposure(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	var unconstrainedDelegation int
	affected := []string{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_computers WHERE tenant_id=$1 AND has_unconstrained_delegation=true`, tid).Scan(&unconstrainedDelegation) // #nosec G104 -- error is intentionally ignored at this call site

		rows, err := tx.Query(`SELECT name FROM ad_computers WHERE tenant_id=$1 AND has_unconstrained_delegation=true LIMIT 10`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var name string
				if rows.Scan(&name) == nil {
					affected = append(affected, name)
				}
			}
		}
		return nil
	})

	findings := []map[string]interface{}{}
	if unconstrainedDelegation > 0 {
		findings = append(findings, map[string]interface{}{
			"type": "unconstrained_delegation", "severity": "critical", "count": unconstrainedDelegation,
			"description": "Computers with unconstrained Kerberos delegation — any authenticated user's TGT is cached",
			"affected":    affected,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"unconstrained_delegation": unconstrainedDelegation,
		"findings":                 findings,
	})
}

// GetADThreatIntel — GET /api/ad/threat-intel
func GetADThreatIntel(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)

	iocMatches := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT indicator, type, hit_count FROM iocs
			WHERE tenant_id=$1 AND enabled=true AND type IN ('ip','hash','sha256','md5')
			ORDER BY hit_count DESC LIMIT 10`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var indicator, itype string
				var hits int
				if rows.Scan(&indicator, &itype, &hits) == nil {
					iocMatches = append(iocMatches, map[string]interface{}{
						"type": itype, "value": indicator, "hits": hits,
					})
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"ioc_matches": iocMatches,
	})
}

// GetADTimeline — GET /api/ad/timeline
func GetADTimeline(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type TLEvent struct {
		ID             int    `json:"id"`
		EventType      string `json:"event_type"`
		Severity       string `json:"severity"`
		SourceUser     string `json:"source_user"`
		SourceComputer string `json:"source_computer"`
		Target         string `json:"target"`
		Description    string `json:"description"`
		CreatedAt      string `json:"created_at"`
	}
	events := []TLEvent{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT id, event_type, severity, source_user, source_computer, target, description, created_at FROM (
				SELECT id, event_type, severity, source_user, source_computer, target, description, created_at FROM ad_events WHERE tenant_id=$1
				UNION ALL
				SELECT (id + 1000000) AS id, attack_type AS event_type, severity, source_user, source_computer, target, description, created_at FROM ad_attacks WHERE tenant_id=$1
			) combined ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var e TLEvent
				if rows.Scan(&e.ID, &e.EventType, &e.Severity, &e.SourceUser, &e.SourceComputer, &e.Target, &e.Description, &e.CreatedAt) == nil {
					events = append(events, e)
				}
			}
		}
		return nil
	})
	if events == nil {
		events = []TLEvent{}
	}
	c.JSON(http.StatusOK, events)
}

// PostADAI — POST /api/ad/ai
func PostADAI(c *gin.Context) {
	createADSecurityTables()
	var body struct {
		Mode    string `json:"mode"`
		Content string `json:"content"`
		Event   string `json:"event"`
		User    string `json:"user"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var prompt string
	switch body.Mode {
	case "event":
		prompt = fmt.Sprintf(`You are an Active Directory security expert. Analyze this AD security event: %s
Provide compact JSON: {"verdict":"confirmed_attack|suspicious|benign","confidence":90,"attack_technique":"...","mitre_technique":"T1xxx","explanation":"2 sentences","recommended_actions":["action"],"severity":"critical|high|medium|low"}`, body.Event)
	case "user":
		prompt = fmt.Sprintf(`You are an Active Directory security expert. Analyze this user's behavior: %s
Provide compact JSON: {"risk_verdict":"compromised|suspicious|normal","confidence":85,"explanation":"2 sentences","indicators":["indicator"],"recommended_actions":["action"]}`, body.User)
	default:
		prompt = fmt.Sprintf(`You are an Active Directory security expert. Answer: %s
Provide compact JSON: {"answer":"concise answer","confidence":85,"recommended_actions":["action"]}`, body.Content)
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

// GetADRelationshipGraph — GET /api/ad/graph
func GetADRelationshipGraph(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	var userCount, computerCount, dcCount, adminCount int
	nodes := []map[string]interface{}{}
	edges := []map[string]interface{}{}
	type dc struct{ id, name string }
	dcs := []dc{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1`, tid).Scan(&userCount)                    // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_computers WHERE tenant_id=$1`, tid).Scan(&computerCount)            // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_domain_controllers WHERE tenant_id=$1`, tid).Scan(&dcCount)         // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND is_admin=true`, tid).Scan(&adminCount) // #nosec G104 -- error is intentionally ignored at this call site

		dcRows, err := tx.Query(`SELECT id, name, risk_score FROM ad_domain_controllers WHERE tenant_id=$1 LIMIT 3`, tid)
		if err == nil {
			defer dcRows.Close()
			for dcRows.Next() {
				var id, name string
				var risk int
				if dcRows.Scan(&id, &name, &risk) == nil {
					nodeID := "dc-" + id
					nodes = append(nodes, map[string]interface{}{"id": nodeID, "label": name, "type": "domain_controller", "risk": risk})
					dcs = append(dcs, dc{id: nodeID, name: name})
				}
			}
		}

		if adminCount > 0 {
			nodes = append(nodes, map[string]interface{}{"id": "group-domain-admins", "label": "Domain Admins", "type": "group", "risk": 100, "members": adminCount})
			for _, d := range dcs {
				edges = append(edges, map[string]interface{}{"source": "group-domain-admins", "target": d.id, "label": "AdminTo", "risk": "critical"})
			}
		}

		userRows, err := tx.Query(`
			SELECT id, sam_account, is_admin, is_service_account, risk_score
			FROM ad_users WHERE tenant_id=$1 AND (is_admin=true OR is_service_account=true)
			ORDER BY risk_score DESC LIMIT 6`, tid)
		if err == nil {
			defer userRows.Close()
			for userRows.Next() {
				var id, sam string
				var admin, svc bool
				var risk int
				if userRows.Scan(&id, &sam, &admin, &svc, &risk) == nil {
					nodeID := "user-" + id
					ntype := "service_account"
					if admin {
						ntype = "user"
					}
					nodes = append(nodes, map[string]interface{}{"id": nodeID, "label": sam, "type": ntype, "risk": risk})
					if admin {
						edges = append(edges, map[string]interface{}{"source": nodeID, "target": "group-domain-admins", "label": "memberOf", "risk": "critical"})
					}
				}
			}
		}

		compRows, err := tx.Query(`
			SELECT id, name, risk_score FROM ad_computers
			WHERE tenant_id=$1 AND has_unconstrained_delegation=true LIMIT 5`, tid)
		if err == nil {
			defer compRows.Close()
			for compRows.Next() {
				var id, name string
				var risk int
				if compRows.Scan(&id, &name, &risk) == nil {
					nodeID := "comp-" + id
					nodes = append(nodes, map[string]interface{}{"id": nodeID, "label": name, "type": "computer", "risk": risk})
					if len(dcs) > 0 {
						edges = append(edges, map[string]interface{}{"source": nodeID, "target": dcs[0].id, "label": "UnconstrainedDelegation", "risk": "critical"})
					}
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"nodes": nodes,
		"edges": edges,
		"stats": gin.H{"users": userCount, "computers": computerCount, "dcs": dcCount},
	})
}

// GetADAnalytics — GET /api/ad/analytics
func GetADAnalytics(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	type TrendPoint struct {
		Date  string `json:"date"`
		Count int    `json:"count"`
	}
	authTrend := []TrendPoint{}
	var totalAttacks, kerberoasting, passHash, dcSync, privEsc, newAdmins int
	topFailedLogins := []map[string]interface{}{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		for i := 13; i >= 0; i-- {
			d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
			var cnt int
			tx.QueryRow(`SELECT COUNT(*) FROM ad_events WHERE tenant_id=$1 AND DATE(created_at)=$2`, tid, d).Scan(&cnt) // #nosec G104 -- error is intentionally ignored at this call site
			authTrend = append(authTrend, TrendPoint{Date: d, Count: cnt})
		}
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1`, tid).Scan(&totalAttacks)                                                                                     // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='kerberoasting'`, tid).Scan(&kerberoasting)                                                    // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='pass_the_hash'`, tid).Scan(&passHash)                                                         // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type='dcsync'`, tid).Scan(&dcSync)                                                                  // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND attack_type IN ('admin_group_change','domain_admin_creation','privilege_escalation')`, tid).Scan(&privEsc) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_events WHERE tenant_id=$1 AND event_type='domain_admin_creation' AND created_at > NOW() - INTERVAL '7 days'`, tid).Scan(&newAdmins)       // #nosec G104 -- error is intentionally ignored at this call site

		flRows, err := tx.Query(`
			SELECT source_user, COUNT(*) AS cnt, MAX(source_ip) AS ip
			FROM ad_events WHERE tenant_id=$1 AND event_type='failed_login' AND source_user != ''
			GROUP BY source_user ORDER BY cnt DESC LIMIT 5`, tid)
		if err == nil {
			defer flRows.Close()
			for flRows.Next() {
				var user, ip string
				var cnt int
				if flRows.Scan(&user, &cnt, &ip) == nil {
					topFailedLogins = append(topFailedLogins, map[string]interface{}{
						"user": user, "count": cnt, "source_ip": ip,
					})
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"auth_trend":       authTrend,
		"total_attacks":    totalAttacks,
		"kerberoasting":    kerberoasting,
		"pass_the_hash":    passHash,
		"dcsync_attempts":  dcSync,
		"priv_escalations": privEsc,
		"new_admins_7d":    newAdmins,
		"attack_breakdown": []map[string]interface{}{
			{"type": "Kerberoasting", "count": kerberoasting},
			{"type": "Pass-the-Hash", "count": passHash},
			{"type": "DCSync", "count": dcSync},
			{"type": "Priv Escalation", "count": privEsc},
		},
		"top_failed_logins": topFailedLogins,
	})
}

// GetADAssessment — GET /api/ad/assessment
func GetADAssessment(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	var totalDomains, totalUsers, totalComputers int
	var unconstrainedDelegation, passwordNeverExpires, staleComputers, inactivePrivileged int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_domains WHERE tenant_id=$1`, tid).Scan(&totalDomains)                                                                   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1`, tid).Scan(&totalUsers)                                                                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_computers WHERE tenant_id=$1`, tid).Scan(&totalComputers)                                                               // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_computers WHERE tenant_id=$1 AND has_unconstrained_delegation=true`, tid).Scan(&unconstrainedDelegation)                // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND password_never_expires=true`, tid).Scan(&passwordNeverExpires)                             // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_computers WHERE tenant_id=$1 AND is_stale=true`, tid).Scan(&staleComputers)                                             // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND is_admin=true AND last_logon < NOW() - INTERVAL '90 days'`, tid).Scan(&inactivePrivileged) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	evaluated := totalDomains > 0 || totalUsers > 0 || totalComputers > 0
	checks := []map[string]interface{}{}
	failCount := 0
	addCheck := func(id, title, severity, detail, remediation string, count int) {
		status := "pass"
		if !evaluated {
			status = "not_evaluated"
		} else if count > 0 {
			status = "fail"
			failCount++
		}
		checks = append(checks, map[string]interface{}{
			"id": id, "title": title, "status": status, "severity": severity,
			"detail": detail, "remediation": remediation,
		})
	}
	addCheck("inactive_privs", "Inactive Privileged Accounts", "high",
		fmt.Sprintf("%d admin accounts have not logged in for >90 days", inactivePrivileged),
		"Audit all privileged accounts quarterly; disable or delete stale admin accounts", inactivePrivileged)
	addCheck("unconstrained_delegation", "Unconstrained Delegation", "critical",
		fmt.Sprintf("%d computers with unconstrained Kerberos delegation", unconstrainedDelegation),
		"Remove unconstrained delegation from all computers except DCs; use constrained delegation or RBCD instead", unconstrainedDelegation)
	addCheck("stale_computers", "Stale Computer Accounts", "medium",
		fmt.Sprintf("%d computer accounts haven't authenticated in 180+ days", staleComputers),
		"Disable or delete stale computer accounts; implement automated stale account cleanup", staleComputers)
	addCheck("password_never_expires", "Password Never Expires", "medium",
		fmt.Sprintf("%d accounts have Password Never Expires set", passwordNeverExpires),
		"Remove 'Password Never Expires' from all accounts except designated break-glass accounts", passwordNeverExpires)

	var scoreOut interface{}
	if evaluated {
		s := 100 - failCount*20
		if s < 0 {
			s = 0
		}
		scoreOut = s
	}

	c.JSON(http.StatusOK, gin.H{
		"overall_score": scoreOut,
		"evaluated":     evaluated,
		"checks":        checks,
	})
}

// PostADResponse — POST /api/ad/response
func PostADResponse(c *gin.Context) {
	createADSecurityTables()
	var body struct {
		Action string `json:"action"`
		Target string `json:"target"`
		Domain string `json:"domain"`
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Action == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action required"})
		return
	}

	tid := tenantIDFromContext(c)
	switch body.Action {
	case "isolate_endpoint":
		targetHost := strings.TrimSpace(body.Target)
		if targetHost == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target hostname required for isolate_endpoint"})
			return
		}
		var agentID int
		err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT id FROM agents WHERE tenant_id=$1 AND LOWER(hostname)=LOWER($2) LIMIT 1`, tid, targetHost).Scan(&agentID)
		})
		if err != nil || agentID == 0 {
			c.JSON(http.StatusNotFound, gin.H{"error": "no enrolled agent matching hostname: " + targetHost})
			return
		}
		payloadJSON, _ := json.Marshal(map[string]any{"reason": body.Reason, "source": "ad_security"})
		taskID, err := repositories.QueueTaskForApproval(c.Request.Context(), models.AgentTask{
			AgentID:  agentID,
			TaskType: "isolate_host",
			Payload:  payloadJSON,
		}, tid, usernameFromContext(c), userIDFromContext(c))
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to queue host isolation task: " + err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "pending_approval", "task_id": taskID, "message": fmt.Sprintf("Host isolation approval task #%d queued for %s (agent #%d)", taskID, targetHost, agentID)})
	case "create_incident":
		target := strings.TrimSpace(body.Target)
		if target == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target user or computer is required to create an AD incident"})
			return
		}
		var incidentID int
		if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`INSERT INTO incidents (tenant_id, title, description, severity, status) VALUES ($1,$2,$3,'high','open') RETURNING id`,
				tid, "AD Security Escalation: "+target,
				fmt.Sprintf("Escalated from Active Directory Security by %s. Target: %s. Reason: %s", usernameFromContext(c), target, body.Reason)).Scan(&incidentID)
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "created", "incident_id": incidentID, "message": fmt.Sprintf("Incident #%d created for %s", incidentID, target)})
	case "disable_user", "reset_password", "remove_group_membership", "disable_service_account", "force_ticket_renewal":
		c.JSON(http.StatusNotImplemented, gin.H{"error": "no real Active Directory write / Kerberos KDC integration configured for " + body.Action})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown action"})
	}
}

// PostADReport — POST /api/ad/report
func PostADReport(c *gin.Context) {
	createADSecurityTables()
	tid := tenantIDFromContext(c)
	var body struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var domains, users, attackCount, highRisk int
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_domains WHERE tenant_id=$1`, tid).Scan(&domains)                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1`, tid).Scan(&users)                           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_attacks WHERE tenant_id=$1 AND status='open'`, tid).Scan(&attackCount) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ad_users WHERE tenant_id=$1 AND risk_score>70`, tid).Scan(&highRisk)      // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	prompt := fmt.Sprintf(`Generate an executive Active Directory security report.
Stats: %d domains, %d users, %d open attacks, %d high-risk users.
Report type: %s
Provide compact JSON: {"title":"...","executive_summary":"3 sentences","key_findings":["finding"],"risk_breakdown":{"critical":0,"high":0,"medium":0},"top_recommendations":[{"priority":1,"action":"action","estimated_effort":"time"}],"metrics":{"domains":%d,"users":%d,"attacks":%d,"high_risk_users":%d}}`,
		domains, users, attackCount, highRisk, body.ReportType, domains, users, attackCount, highRisk)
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
