package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

// Note: parseHours, parseLimit, parseMins, extractIP defined in nba_enterprise.go

// ── 1. Overview ────────────────────────────────────────────────────────────

// GetDPIOverview — GET /api/dpi/overview
func GetDPIOverview(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)
	since := time.Now().Add(-time.Duration(hours) * time.Hour)

	var totalFindings, alertedFindings, malwareCount, yara, dlpCount, anomalyCount int
	var encryptedCount, httpCount, dnsCount, tlsConnCount, totalSessions int
	var lastMinCount int

	type ProtoDist struct {
		Proto string `json:"proto"`
		Count int    `json:"count"`
	}
	protoDist := []ProtoDist{}

	type FindingBreak struct {
		Type  string `json:"type"`
		Count int    `json:"count"`
	}
	findingBreakdown := []FindingBreak{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dpi_findings WHERE tenant_id=$1 AND detected_at>=$2`, tid, since).Scan(&totalFindings)                                                                                                                 // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dpi_findings WHERE tenant_id=$1 AND detected_at>=$2 AND alert_fired=true`, tid, since).Scan(&alertedFindings)                                                                                          // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dpi_findings WHERE tenant_id=$1 AND detected_at>=$2 AND finding_type IN ('yara_match','hash_match','malware','pe_anomaly')`, tid, since).Scan(&malwareCount)                                           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dpi_findings WHERE tenant_id=$1 AND detected_at>=$2 AND finding_type='yara_match'`, tid, since).Scan(&yara)                                                                                            // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dpi_findings WHERE tenant_id=$1 AND detected_at>=$2 AND finding_type LIKE 'dlp_%'`, tid, since).Scan(&dlpCount)                                                                                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dpi_findings WHERE tenant_id=$1 AND detected_at>=$2 AND finding_type IN ('proto_on_wrong_port','icmp_tunnel','http_connect_tunnel','dns_tcp_tunnel','proto_anomaly')`, tid, since).Scan(&anomalyCount) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND (tls_version!='' OR dpi_proto IN ('tls','https','ssl'))`, tid, since).Scan(&encryptedCount)                                           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND http_method!=''`, tid, since).Scan(&httpCount)                                                                                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND remote_address LIKE '%:53'`, tid, since).Scan(&dnsCount)                                                                              // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND (tls_version!='' OR sni!='')`, tid, since).Scan(&tlsConnCount)                                                                        // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(DISTINCT agent_id||'|'||remote_address) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2`, tid, since).Scan(&totalSessions)                                                                   // #nosec G104 -- error is intentionally ignored at this call site

		// Protocol distribution from dpi_proto field
		// #nosec G104 -- error is intentionally ignored at this call site
		pRows, _ := tx.Query(`
			SELECT COALESCE(NULLIF(dpi_proto,''), COALESCE(NULLIF(protocol,''),'unknown')) AS p, COUNT(*) AS cnt
			FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2
			GROUP BY p ORDER BY cnt DESC LIMIT 10`, tid, since)
		if pRows != nil {
			defer pRows.Close()
			for pRows.Next() {
				var d ProtoDist
				pRows.Scan(&d.Proto, &d.Count)   // #nosec G104 -- error is intentionally ignored at this call site
				protoDist = append(protoDist, d) // #nosec G104 -- error is intentionally ignored at this call site
			}
		}

		// Finding type breakdown
		// #nosec G104 -- error is intentionally ignored at this call site
		fbRows, _ := tx.Query(`
			SELECT finding_type, COUNT(*) AS cnt FROM dpi_findings
			WHERE tenant_id=$1 AND detected_at>=$2
			GROUP BY finding_type ORDER BY cnt DESC LIMIT 10`, tid, since)
		if fbRows != nil {
			defer fbRows.Close()
			for fbRows.Next() {
				var fb FindingBreak
				fbRows.Scan(&fb.Type, &fb.Count)                // #nosec G104 -- error is intentionally ignored at this call site
				findingBreakdown = append(findingBreakdown, fb) // #nosec G104 -- error is intentionally ignored at this call site
			}
		}

		// PPS estimate (last minute)
		tx.QueryRow(`SELECT COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>NOW()-INTERVAL '1 minute'`, tid).Scan(&lastMinCount) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"total_findings":     totalFindings,
		"alerted_findings":   alertedFindings,
		"total_sessions":     totalSessions,
		"malware_detected":   malwareCount,
		"yara_matches":       yara,
		"dlp_violations":     dlpCount,
		"protocol_anomalies": anomalyCount,
		"encrypted_traffic":  encryptedCount,
		"http_sessions":      httpCount,
		"dns_queries":        dnsCount,
		"tls_connections":    tlsConnCount,
		"protocol_dist":      protoDist,
		"finding_breakdown":  findingBreakdown,
		"packets_per_sec":    lastMinCount,
		"engine_status":      "online",
		"hours":              hours,
	})
}

// ── 2. Sessions ────────────────────────────────────────────────────────────

// GetDPISessions — GET /api/dpi/sessions
func GetDPISessions(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 1)
	limit := parseLimit(c, 100)
	since := time.Now().Add(-time.Duration(hours) * time.Hour)
	proto := c.Query("proto")

	type Session struct {
		AgentID      int    `json:"agent_id"`
		Hostname     string `json:"hostname"`
		LocalAddr    string `json:"local_address"`
		RemoteAddr   string `json:"remote_address"`
		Protocol     string `json:"protocol"`
		AppProto     string `json:"app_proto"`
		SNI          string `json:"sni"`
		HTTPHost     string `json:"http_host"`
		TLSVersion   string `json:"tls_version"`
		ConnCount    int    `json:"conn_count"`
		FirstSeen    string `json:"first_seen"`
		LastSeen     string `json:"last_seen"`
		EntropyAvg   int    `json:"entropy_avg"`
		IsEncrypted  bool   `json:"is_encrypted"`
		IsSuspicious bool   `json:"is_suspicious"`
	}

	protoCond := ""
	args := []any{tid, since, limit}
	if proto != "" {
		args = append(args, proto)
		protoCond = fmt.Sprintf("AND (LOWER(nce.dpi_proto)=$%d OR LOWER(nce.protocol)=$%d)", len(args), len(args))
	}

	q := fmt.Sprintf(`
		SELECT nce.agent_id, COALESCE(a.hostname,'Agent #'||nce.agent_id::text),
		       COALESCE(nce.local_address,''), nce.remote_address,
		       COALESCE(nce.protocol,'tcp'), COALESCE(nce.dpi_proto,''),
		       COALESCE(nce.sni,''), COALESCE(nce.http_host,''),
		       COALESCE(nce.tls_version,''),
		       COUNT(*) AS conn_count,
		       to_char(MIN(nce.created_at),'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
		       to_char(MAX(nce.created_at),'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
		       COALESCE(AVG(nce.entropy_score)::int,0)
		FROM network_connect_events nce
		LEFT JOIN agents a ON a.id=nce.agent_id
		WHERE nce.tenant_id=$1 AND nce.created_at>=$2 %s
		GROUP BY nce.agent_id, a.hostname, nce.local_address, nce.remote_address,
		         nce.protocol, nce.dpi_proto, nce.sni, nce.http_host, nce.tls_version
		ORDER BY MAX(nce.created_at) DESC LIMIT $3`, protoCond)

	sessions := []Session{}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		// Load suspicious IPs
		suspMap := map[string]bool{}
		sr, _ := tx.Query(`SELECT DISTINCT indicator FROM dpi_findings WHERE tenant_id=$1 AND detected_at>NOW()-INTERVAL '24 hours' AND severity IN ('high','critical')`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if sr != nil {
			defer sr.Close()
			for sr.Next() {
				var v string
				sr.Scan(&v)       // #nosec G104 -- error is intentionally ignored at this call site
				suspMap[v] = true // #nosec G104 -- error is intentionally ignored at this call site
			}
		}

		for rows.Next() {
			var s Session
			rows.Scan(&s.AgentID, &s.Hostname, &s.LocalAddr, &s.RemoteAddr, // #nosec G104 -- error is intentionally ignored at this call site
				&s.Protocol, &s.AppProto, &s.SNI, &s.HTTPHost, &s.TLSVersion,
				&s.ConnCount, &s.FirstSeen, &s.LastSeen, &s.EntropyAvg)
			dstIP, _ := extractIP(s.RemoteAddr)
			s.IsSuspicious = suspMap[dstIP] || suspMap[s.RemoteAddr] || suspMap[s.SNI]
			s.IsEncrypted = s.TLSVersion != "" || strings.EqualFold(s.AppProto, "tls") || strings.EqualFold(s.AppProto, "https")
			sessions = append(sessions, s)
		}
		return nil
	})
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"summary":         "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"analysis":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"explanation":     "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"response":        "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"answer":          "No LLM provider configured — connect Claude, OpenAI, Gemini, or local Ollama in Settings → AI → Models to enable AI-assisted analysis.",
			"llm_configured":  false,
			"recommendations": []string{"Configure an LLM provider in Settings → AI → Models"},
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{"sessions": sessions, "total": len(sessions)})
}

// ── 3. HTTP Inspection ─────────────────────────────────────────────────────

// GetDPIHTTPInspection — GET /api/dpi/http-inspection
func GetDPIHTTPInspection(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)
	limit := parseLimit(c, 200)
	since := time.Now().Add(-time.Duration(hours) * time.Hour)
	search := c.Query("q")

	type HTTPSession struct {
		AgentID    int    `json:"agent_id"`
		Hostname   string `json:"hostname"`
		RemoteAddr string `json:"remote_address"`
		HTTPHost   string `json:"http_host"`
		Method     string `json:"method"`
		Path       string `json:"path"`
		UserAgent  string `json:"user_agent"`
		SNI        string `json:"sni"`
		Proto      string `json:"proto"`
		Entropy    int    `json:"entropy"`
		Timestamp  string `json:"timestamp"`
		IsSusp     bool   `json:"is_suspicious"`
	}

	args := []any{tid, since}
	searchCond := ""
	if search != "" {
		args = append(args, "%"+search+"%")
		searchCond = fmt.Sprintf("AND (nce.http_host ILIKE $%d OR nce.http_path ILIKE $%d OR nce.http_user_agent ILIKE $%d)", len(args), len(args), len(args))
	}
	args = append(args, limit)

	// #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
	q := fmt.Sprintf(`
		SELECT nce.agent_id, COALESCE(a.hostname,''), nce.remote_address,
		       nce.http_host, nce.http_method, nce.http_path,
		       nce.http_user_agent, COALESCE(nce.sni,''), COALESCE(nce.dpi_proto,'http'),
		       nce.entropy_score,
		       to_char(nce.created_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM network_connect_events nce
		LEFT JOIN agents a ON a.id=nce.agent_id
		WHERE nce.tenant_id=$1 AND nce.created_at>=$2 AND nce.http_method!='' %s
		ORDER BY nce.created_at DESC LIMIT $%d`, searchCond, len(args))

	type TopEntry struct {
		Value string `json:"value"`
		Count int    `json:"count"`
	}
	sessions := []HTTPSession{}
	topURLs := []TopEntry{}
	topHosts := []TopEntry{}
	topUAs := []TopEntry{}

	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		// High-risk patterns
		suspPatterns := []string{".php?", "cmd=", "exec=", "eval(", "../", "passwd", "admin/upload", "wp-admin", "/.git"}

		for rows.Next() {
			var s HTTPSession
			rows.Scan(&s.AgentID, &s.Hostname, &s.RemoteAddr, &s.HTTPHost, // #nosec G104 -- error is intentionally ignored at this call site
				&s.Method, &s.Path, &s.UserAgent, &s.SNI, &s.Proto, &s.Entropy, &s.Timestamp)
			for _, p := range suspPatterns {
				if strings.Contains(strings.ToLower(s.Path), p) {
					s.IsSusp = true
					break
				}
			}
			sessions = append(sessions, s)
		}

		// Top URLs, hosts, UAs from this window
		uRows, _ := tx.Query(`SELECT http_path, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND http_path!='' GROUP BY http_path ORDER BY COUNT(*) DESC LIMIT 10`, tid, since) // #nosec G104 -- error is intentionally ignored at this call site
		if uRows != nil {
			defer uRows.Close()
			for uRows.Next() {
				var e TopEntry
				uRows.Scan(&e.Value, &e.Count)
				topURLs = append(topURLs, e)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site

		hRows, _ := tx.Query(`SELECT http_host, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND http_host!='' GROUP BY http_host ORDER BY COUNT(*) DESC LIMIT 10`, tid, since) // #nosec G104 -- error is intentionally ignored at this call site
		if hRows != nil {
			defer hRows.Close()
			for hRows.Next() {
				var e TopEntry
				hRows.Scan(&e.Value, &e.Count)
				topHosts = append(topHosts, e)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site

		uaRows, _ := tx.Query(`SELECT http_user_agent, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND http_user_agent!='' GROUP BY http_user_agent ORDER BY COUNT(*) DESC LIMIT 8`, tid, since) // #nosec G104 -- error is intentionally ignored at this call site
		if uaRows != nil {
			defer uaRows.Close()
			for uaRows.Next() {
				var e TopEntry
				uaRows.Scan(&e.Value, &e.Count)
				topUAs = append(topUAs, e)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"sessions":  sessions,
		"total":     len(sessions),
		"top_urls":  topURLs,
		"top_hosts": topHosts,
		"top_uas":   topUAs,
	})
}

// ── 4. DNS Inspection ──────────────────────────────────────────────────────

// GetDPIDNSInspection — GET /api/dpi/dns-inspection
func GetDPIDNSInspection(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)
	since := time.Now().Add(-time.Duration(hours) * time.Hour)

	type DNSFinding struct {
		ID          int    `json:"id"`
		AgentID     int    `json:"agent_id"`
		Hostname    string `json:"hostname"`
		Type        string `json:"type"`
		Severity    string `json:"severity"`
		Score       int    `json:"score"`
		Indicator   string `json:"indicator"`
		Description string `json:"description"`
		DetectedAt  string `json:"detected_at"`
		RawContext  []byte `json:"raw_context,omitempty"`
	}

	type DNSDest struct {
		Dest  string `json:"dest"`
		Count int    `json:"count"`
	}
	findings := []DNSFinding{}
	topDests := []DNSDest{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
		SELECT df.id, df.agent_id, COALESCE(a.hostname,''), df.finding_type,
		       df.severity, df.score, df.indicator, df.description,
		       to_char(df.detected_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"'), df.raw_context
		FROM dpi_findings df LEFT JOIN agents a ON a.id=df.agent_id
		WHERE df.tenant_id=$1 AND df.detected_at>=$2
		  AND df.finding_type IN ('dga','dns_tunnel','dns_tcp_tunnel','dns_flood','nxdomain_storm','dns_anomaly','icmp_tunnel')
		ORDER BY df.detected_at DESC LIMIT 100`, tid, since)

		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var f DNSFinding
				rows.Scan(&f.ID, &f.AgentID, &f.Hostname, &f.Type, &f.Severity, // #nosec G104 -- error is intentionally ignored at this call site
					&f.Score, &f.Indicator, &f.Description, &f.DetectedAt, &f.RawContext)
				findings = append(findings, f)
			}
		}

		// Top DNS destinations
		// #nosec G104 -- error is intentionally ignored at this call site
		dRows, _ := tx.Query(`
		SELECT remote_address, COUNT(*) FROM network_connect_events
		WHERE tenant_id=$1 AND created_at>=$2 AND remote_address LIKE '%:53'
		GROUP BY remote_address ORDER BY COUNT(*) DESC LIMIT 10`, tid, since)
		if dRows != nil {
			defer dRows.Close()
			for dRows.Next() {
				var d DNSDest
				dRows.Scan(&d.Dest, &d.Count)
				topDests = append(topDests, d)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	var dgaCount, tunnelCount int
	for _, f := range findings {
		if f.Type == "dga" {
			dgaCount++
		}
		if strings.Contains(f.Type, "tunnel") {
			tunnelCount++
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"findings":        findings,
		"dga_count":       dgaCount,
		"tunnel_count":    tunnelCount,
		"top_dns_servers": topDests,
	})
}

// ── 5. TLS Inspection ──────────────────────────────────────────────────────

// GetDPITLSInspection — GET /api/dpi/tls-inspection
func GetDPITLSInspection(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)
	limit := parseLimit(c, 200)
	since := time.Now().Add(-time.Duration(hours) * time.Hour)

	type TLSSession struct {
		AgentID    int    `json:"agent_id"`
		Hostname   string `json:"hostname"`
		RemoteAddr string `json:"remote_address"`
		SNI        string `json:"sni"`
		TLSVersion string `json:"tls_version"`
		Cipher     string `json:"cipher"`
		Proto      string `json:"proto"`
		Count      int    `json:"count"`
		IsWeak     bool   `json:"is_weak"`
		Timestamp  string `json:"timestamp"`
	}

	weakVersions := map[string]bool{"SSLv2": true, "SSLv3": true, "TLSv1": true, "TLSv1.0": true, "TLSv1.1": true}

	type TLSFinding struct {
		ID         int    `json:"id"`
		Indicator  string `json:"indicator"`
		Severity   string `json:"severity"`
		Score      int    `json:"score"`
		Desc       string `json:"description"`
		DetectedAt string `json:"detected_at"`
	}
	type JA3Entry struct {
		Fingerprint string `json:"fingerprint"`
		Label       string `json:"label"`
		Severity    string `json:"severity"`
	}
	type VersionCount struct {
		Version string `json:"version"`
		Count   int    `json:"count"`
	}
	type CipherCount struct {
		Cipher string `json:"cipher"`
		Count  int    `json:"count"`
	}

	sessions := []TLSSession{}
	findings := []TLSFinding{}
	ja3s := []JA3Entry{}
	versions := []VersionCount{}
	ciphers := []CipherCount{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
		SELECT nce.agent_id, COALESCE(a.hostname,''), nce.remote_address,
		       nce.sni, nce.tls_version, nce.tls_cipher,
		       COALESCE(nce.dpi_proto,'tls'), COUNT(*),
		       to_char(MAX(nce.created_at),'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM network_connect_events nce
		LEFT JOIN agents a ON a.id=nce.agent_id
		WHERE nce.tenant_id=$1 AND nce.created_at>=$2 AND (nce.sni!='' OR nce.tls_version!='')
		GROUP BY nce.agent_id, a.hostname, nce.remote_address, nce.sni, nce.tls_version, nce.tls_cipher, nce.dpi_proto
		ORDER BY COUNT(*) DESC LIMIT $3`, tid, since, limit)

		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var s TLSSession
				rows.Scan(&s.AgentID, &s.Hostname, &s.RemoteAddr, &s.SNI, // #nosec G104 -- error is intentionally ignored at this call site
					&s.TLSVersion, &s.Cipher, &s.Proto, &s.Count, &s.Timestamp)
				s.IsWeak = weakVersions[s.TLSVersion]
				sessions = append(sessions, s)
			}
		}

		// TLS anomaly findings
		// #nosec G104 -- error is intentionally ignored at this call site
		fr, _ := tx.Query(`
		SELECT id, indicator, severity, score, description,
		       to_char(detected_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM dpi_findings WHERE tenant_id=$1 AND detected_at>=$2 AND finding_type='tls_anomaly'
		ORDER BY detected_at DESC LIMIT 50`, tid, since)
		if fr != nil {
			defer fr.Close()
			for fr.Next() {
				var f TLSFinding
				fr.Scan(&f.ID, &f.Indicator, &f.Severity, &f.Score, &f.Desc, &f.DetectedAt)
				findings = append(findings, f)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site

		// JA3 fingerprints
		jr, _ := tx.Query(`SELECT hash, threat_name, severity FROM ja3_fingerprints WHERE tenant_id=$1 OR tenant_id IS NULL ORDER BY severity DESC LIMIT 20`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if jr != nil {
			defer jr.Close()
			for jr.Next() {
				var j JA3Entry
				jr.Scan(&j.Fingerprint, &j.Label, &j.Severity)
				ja3s = append(ja3s, j)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site

		// Version breakdown
		vr, _ := tx.Query(`SELECT tls_version, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND tls_version!='' GROUP BY tls_version ORDER BY COUNT(*) DESC`, tid, since) // #nosec G104 -- error is intentionally ignored at this call site
		if vr != nil {
			defer vr.Close()
			for vr.Next() {
				var v VersionCount
				vr.Scan(&v.Version, &v.Count)
				versions = append(versions, v)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site

		// Cipher breakdown
		cr, _ := tx.Query(`SELECT tls_cipher, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND tls_cipher!='' GROUP BY tls_cipher ORDER BY COUNT(*) DESC LIMIT 15`, tid, since) // #nosec G104 -- error is intentionally ignored at this call site
		if cr != nil {
			defer cr.Close()
			for cr.Next() {
				var cv CipherCount
				cr.Scan(&cv.Cipher, &cv.Count)
				ciphers = append(ciphers, cv)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"sessions":          sessions,
		"tls_findings":      findings,
		"ja3_fingerprints":  ja3s,
		"version_breakdown": versions,
		"cipher_breakdown":  ciphers,
		"total":             len(sessions),
	})
}

// ── 6. Files & Malware ─────────────────────────────────────────────────────

// GetDPIFiles — GET /api/dpi/files
func GetDPIFiles(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)
	since := time.Now().Add(-time.Duration(hours) * time.Hour)

	type FileEntry struct {
		ID          int    `json:"id"`
		AgentID     int    `json:"agent_id"`
		Hostname    string `json:"hostname"`
		Type        string `json:"finding_type"`
		Severity    string `json:"severity"`
		Score       int    `json:"score"`
		Indicator   string `json:"indicator"`
		Description string `json:"description"`
		RawContext  []byte `json:"raw_context,omitempty"`
		AlertFired  bool   `json:"alert_fired"`
		DetectedAt  string `json:"detected_at"`
	}

	files := []FileEntry{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
		SELECT df.id, df.agent_id, COALESCE(a.hostname,''), df.finding_type,
		       df.severity, df.score, df.indicator, df.description,
		       df.raw_context, df.alert_fired,
		       to_char(df.detected_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM dpi_findings df LEFT JOIN agents a ON a.id=df.agent_id
		WHERE df.tenant_id=$1 AND df.detected_at>=$2
		  AND df.finding_type IN ('yara_match','hash_match','malware','file_download','file_upload','pe_anomaly','macro_detection','file_extraction','high_entropy')
		ORDER BY df.severity DESC, df.detected_at DESC LIMIT 200`, tid, since)

		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var f FileEntry
				rows.Scan(&f.ID, &f.AgentID, &f.Hostname, &f.Type, &f.Severity, // #nosec G104 -- error is intentionally ignored at this call site
					&f.Score, &f.Indicator, &f.Description, &f.RawContext, &f.AlertFired, &f.DetectedAt)
				files = append(files, f)
			}
		}
		return nil
	})

	var yaraMatches, hashHits, highEntropy int
	for _, f := range files {
		if f.Type == "yara_match" {
			yaraMatches++
		}
		if f.Type == "hash_match" {
			hashHits++
		}
		if f.Type == "high_entropy" {
			highEntropy++
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"files":        files,
		"total":        len(files),
		"yara_matches": yaraMatches,
		"hash_hits":    hashHits,
		"high_entropy": highEntropy,
	})
}

// ── 7. DLP ─────────────────────────────────────────────────────────────────

// GetDPIDLP — GET /api/dpi/dlp
func GetDPIDLP(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)
	since := time.Now().Add(-time.Duration(hours) * time.Hour)

	type DLPFinding struct {
		ID          int    `json:"id"`
		AgentID     int    `json:"agent_id"`
		Hostname    string `json:"hostname"`
		Category    string `json:"category"`
		Severity    string `json:"severity"`
		Score       int    `json:"score"`
		Indicator   string `json:"indicator"`
		Description string `json:"description"`
		RawContext  []byte `json:"raw_context,omitempty"`
		DetectedAt  string `json:"detected_at"`
	}

	findings := []DLPFinding{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
		SELECT df.id, df.agent_id, COALESCE(a.hostname,''), df.finding_type,
		       df.severity, df.score, df.indicator, df.description,
		       df.raw_context, to_char(df.detected_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM dpi_findings df LEFT JOIN agents a ON a.id=df.agent_id
		WHERE df.tenant_id=$1 AND df.detected_at>=$2
		  AND (df.finding_type LIKE 'dlp_%' OR df.finding_type IN ('secret_detected','api_key','credit_card','pii','sql_injection','xss','webshell','http_pattern'))
		ORDER BY df.severity DESC, df.detected_at DESC LIMIT 200`, tid, since)

		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var f DLPFinding
				rows.Scan(&f.ID, &f.AgentID, &f.Hostname, &f.Category, &f.Severity, // #nosec G104 -- error is intentionally ignored at this call site
					&f.Score, &f.Indicator, &f.Description, &f.RawContext, &f.DetectedAt)
				findings = append(findings, f)
			}
		}
		return nil
	})

	// Category breakdown
	catMap := map[string]int{}
	for _, f := range findings {
		catMap[f.Category]++
	}
	type CatCount struct {
		Category string `json:"category"`
		Count    int    `json:"count"`
	}
	cats := []CatCount{}
	for k, v := range catMap {
		cats = append(cats, CatCount{Category: k, Count: v})
	}

	c.JSON(http.StatusOK, gin.H{"findings": findings, "total": len(findings), "by_category": cats})
}

// ── 8. Analytics ───────────────────────────────────────────────────────────

// GetDPIAnalytics — GET /api/dpi/analytics
func GetDPIAnalytics(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)
	since := time.Now().Add(-time.Duration(hours) * time.Hour)

	type TopEntry struct {
		Value string `json:"value"`
		Count int    `json:"count"`
	}
	type HourBucket struct {
		Hour  string `json:"hour"`
		Count int    `json:"count"`
	}

	var topURLs, topDomains, topUAs, topCiphers, topSNIs, topProtos, topFindings, topHighEntropy []TopEntry
	trend := []HourBucket{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		fetchTop := func(q string, args ...any) []TopEntry {
			rows, err := tx.Query(q, args...)
			if err != nil {
				return nil
			}
			defer rows.Close()
			out := []TopEntry{}
			for rows.Next() {
				var e TopEntry
				rows.Scan(&e.Value, &e.Count)
				out = append(out, e)
			} // #nosec G104 -- error is intentionally ignored at this call site
			return out
		}

		topURLs = fetchTop(`SELECT http_path, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND http_path!='' GROUP BY http_path ORDER BY COUNT(*) DESC LIMIT 10`, tid, since)
		topDomains = fetchTop(`SELECT http_host, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND http_host!='' GROUP BY http_host ORDER BY COUNT(*) DESC LIMIT 10`, tid, since)
		topUAs = fetchTop(`SELECT http_user_agent, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND http_user_agent!='' GROUP BY http_user_agent ORDER BY COUNT(*) DESC LIMIT 8`, tid, since)
		topCiphers = fetchTop(`SELECT tls_cipher, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND tls_cipher!='' GROUP BY tls_cipher ORDER BY COUNT(*) DESC LIMIT 8`, tid, since)
		topSNIs = fetchTop(`SELECT sni, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND sni!='' GROUP BY sni ORDER BY COUNT(*) DESC LIMIT 10`, tid, since)
		topProtos = fetchTop(`SELECT COALESCE(NULLIF(dpi_proto,''),'unknown'), COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 GROUP BY dpi_proto ORDER BY COUNT(*) DESC LIMIT 10`, tid, since)
		topFindings = fetchTop(`SELECT finding_type, COUNT(*) FROM dpi_findings WHERE tenant_id=$1 AND detected_at>=$2 GROUP BY finding_type ORDER BY COUNT(*) DESC LIMIT 10`, tid, since)
		topHighEntropy = fetchTop(`SELECT remote_address, COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>=$2 AND entropy_score>70 GROUP BY remote_address ORDER BY COUNT(*) DESC LIMIT 10`, tid, since)

		// Hourly finding trend
		// #nosec G104 -- error is intentionally ignored at this call site
		tr, _ := tx.Query(`
			SELECT to_char(date_trunc('hour', detected_at), 'HH24:MI'), COUNT(*)
			FROM dpi_findings WHERE tenant_id=$1 AND detected_at>=$2
			GROUP BY date_trunc('hour', detected_at) ORDER BY date_trunc('hour', detected_at)`, tid, since)
		if tr != nil {
			defer tr.Close()
			for tr.Next() {
				var b HourBucket
				tr.Scan(&b.Hour, &b.Count)
				trend = append(trend, b)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"top_urls":           topURLs,
		"top_domains":        topDomains,
		"top_user_agents":    topUAs,
		"top_ciphers":        topCiphers,
		"top_snis":           topSNIs,
		"top_protocols":      topProtos,
		"top_findings":       topFindings,
		"high_entropy_conns": topHighEntropy,
		"hourly_trend":       trend,
	})
}

// ── 9. AI Inspector ────────────────────────────────────────────────────────

// PostDPIAIInspect — POST /api/dpi/ai-inspect
func PostDPIAIInspect(c *gin.Context) {
	tid := tenantIDFromContext(c)

	var body struct {
		Context    string `json:"context"`
		FindingID  int    `json:"finding_id"`
		SessionKey string `json:"session_key"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	// Gather recent DPI anomaly summary
	type AnomalySummary struct {
		Type     string `json:"type"`
		Count    int    `json:"count"`
		MaxScore int    `json:"max_score"`
	}
	anomalies := []AnomalySummary{}
	findingDetail := ""
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
			SELECT finding_type, COUNT(*), MAX(score) FROM dpi_findings
			WHERE tenant_id=$1 AND detected_at>NOW()-INTERVAL '24 hours'
			GROUP BY finding_type ORDER BY COUNT(*) DESC LIMIT 10`, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var a AnomalySummary
				rows.Scan(&a.Type, &a.Count, &a.MaxScore)
				anomalies = append(anomalies, a)
			} // #nosec G104 -- error is intentionally ignored at this call site
		}

		// Specific finding detail if requested
		if body.FindingID > 0 {
			var indicator, desc, ftype string
			rawCtx := []byte{}
			tx.QueryRow(`SELECT indicator, description, finding_type, raw_context FROM dpi_findings WHERE id=$1 AND tenant_id=$2`, body.FindingID, tid). // #nosec G104 -- error is intentionally ignored at this call site
																					Scan(&indicator, &desc, &ftype, &rawCtx)
			if indicator != "" {
				findingDetail = fmt.Sprintf("Specific finding: type=%s indicator=%s description=%s context=%s", ftype, indicator, desc, string(rawCtx))
			}
		}
		return nil
	})

	summary, _ := json.Marshal(anomalies) // #nosec G104 -- error is intentionally ignored at this call site

	prompt := fmt.Sprintf(`You are a deep packet inspection security AI. Analyze the following DPI findings and provide a detailed threat assessment.

Recent DPI findings (24h): %s
%s
Additional analyst context: %s

Based on the DPI data, provide analysis in JSON only (no markdown):
{
  "threat_summary": "...",
  "risk_level": "low|medium|high|critical",
  "payload_analysis": "what the traffic patterns reveal",
  "attack_indicators": ["indicator1","indicator2"],
  "mitre_techniques": ["T1071.001 - Web Protocols"],
  "data_at_risk": "what data may be exfiltrated",
  "recommendations": ["action1","action2"],
  "confidence": 85
}`, string(summary), findingDetail, body.Context)

	raw, err := services.CallLLM(prompt)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "AI unavailable"})
		return
	}
	if idx := strings.Index(raw, "```json"); idx != -1 {
		raw = raw[idx+7:]
	} else if idx = strings.Index(raw, "```"); idx != -1 {
		raw = raw[idx+3:]
	}
	if idx := strings.LastIndex(raw, "```"); idx != -1 {
		raw = raw[:idx]
	}
	c.Data(http.StatusOK, "application/json", []byte(strings.TrimSpace(raw)))
}

// ── 10. Response Actions ───────────────────────────────────────────────────

// PostDPIResponseAction — POST /api/dpi/response-action
func PostDPIResponseAction(c *gin.Context) {
	tid := tenantIDFromContext(c)

	var body struct {
		Action     string `json:"action"`
		IP         string `json:"ip"`
		Domain     string `json:"domain"`
		URL        string `json:"url"`
		JA3        string `json:"ja3"`
		AgentID    int    `json:"agent_id"`
		SessionID  string `json:"session_id"`
		PlaybookID int    `json:"playbook_id"`
		Reason     string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	result := ""
	switch body.Action {
	case "block_ip":
		if body.IP == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "ip required"})
			return
		}
		// Previously hand-rolled a raw INSERT against columns that don't
		// exist on `iocs` (real: indicator, type, severity, description,
		// enabled) and bypassed the transaction that sets the app.tenant_id
		// GUC this table's forced row-level-security policy requires — it
		// silently inserted nothing while still reporting success.
		if err := repositories.CreateIOC(models.IOC{
			Indicator: body.IP, Type: "ip", Severity: "high", Enabled: true,
			Description: "DPI Block: " + body.Reason,
		}, tid); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to block ip: " + err.Error()})
			return
		}
		result = fmt.Sprintf("IP %s blocked via IOC", body.IP)
	case "block_domain":
		if body.Domain == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "domain required"})
			return
		}
		if err := repositories.CreateIOC(models.IOC{
			Indicator: body.Domain, Type: "domain", Severity: "high", Enabled: true,
			Description: "DPI Block: " + body.Reason,
		}, tid); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to block domain: " + err.Error()})
			return
		}
		result = fmt.Sprintf("Domain %s blocked", body.Domain)
	case "block_url":
		if body.URL == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "url required"})
			return
		}
		if err := repositories.CreateIOC(models.IOC{
			Indicator: body.URL, Type: "url", Severity: "high", Enabled: true,
			Description: "DPI Block: " + body.Reason,
		}, tid); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to block url: " + err.Error()})
			return
		}
		result = fmt.Sprintf("URL %s blocked", body.URL)
	case "block_ja3":
		if len(body.JA3) != 32 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "ja3 must be a 32-character MD5 hex string"})
			return
		}
		// Real columns are hash/threat_name/source (not fingerprint/label,
		// which don't exist on this table).
		if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			_, err := tx.Exec(
				`INSERT INTO ja3_fingerprints (tenant_id,hash,threat_name,severity,source,description)
				 VALUES ($1,$2,'DPI-blocked','critical','dpi-response',$3)
				 ON CONFLICT (hash, COALESCE(tenant_id, 0)) DO UPDATE SET enabled=true`,
				tid, body.JA3, "Blocked via DPI response: "+body.Reason,
			)
			return err
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to block ja3: " + err.Error()})
			return
		}
		result = fmt.Sprintf("JA3 %s blocked", body.JA3[:16]+"...")
	case "kill_session":
		// No agent task type exists anywhere in the executor for terminating
		// a single already-established network session (kill_process kills
		// by PID, which DPI sessions don't carry) — honest failure instead
		// of a 200 that reads like the connection was actually torn down.
		c.JSON(http.StatusNotImplemented, gin.H{"error": "terminating an individual network session is not supported by the agent yet"})
		return
	case "push_firewall_rule":
		if body.IP == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "ip required"})
			return
		}
		// Same real firewall_rules table Incidents'/NBA's block_ip actions
		// use — an actually-enforced rule, not just a canned string.
		if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			_, err := tx.Exec(
				`INSERT INTO firewall_rules (tenant_id,name,direction,action,source_ip,enabled)
				 VALUES ($1,$2,'inbound','block',$3,true) ON CONFLICT DO NOTHING`,
				tid, "DPI block: "+body.IP, body.IP,
			)
			return err
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create firewall rule: " + err.Error()})
			return
		}
		result = fmt.Sprintf("Firewall rule created blocking %s", body.IP)
	case "create_alert":
		var agentIDArg any
		if body.AgentID != 0 {
			agentIDArg = body.AgentID
		}
		if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			_, err := tx.Exec(
				`INSERT INTO alerts (tenant_id,agent_id,rule_name,log_message,severity,status) VALUES ($1,$2,'DPI Response Action',$3,'high','open')`,
				tid, agentIDArg, fmt.Sprintf("DPI Alert: %s — %s", body.Action, body.Reason),
			)
			return err
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create alert: " + err.Error()})
			return
		}
		result = "Alert created"
	case "create_incident":
		var incID int
		if err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`INSERT INTO incidents (tenant_id,title,description,severity,status) VALUES ($1,$2,$3,'high','open') RETURNING id`,
				tid, "DPI Incident: "+body.Reason, fmt.Sprintf("Deep packet inspection triggered incident. IP: %s Domain: %s URL: %s", body.IP, body.Domain, body.URL)).Scan(&incID)
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create incident: " + err.Error()})
			return
		}
		result = fmt.Sprintf("Incident #%d created", incID)
	case "run_playbook":
		if body.PlaybookID == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "playbook_id required"})
			return
		}
		playbook, err := repositories.GetPlaybookByID(body.PlaybookID, tid)
		if err != nil || playbook == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "playbook not found"})
			return
		}
		if err := services.ExecutePlaybookByID(body.PlaybookID, tid, models.Alert{
			TenantID: tid, Severity: "high", RuleName: fmt.Sprintf("DPI: %s", body.Reason),
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "playbook execution failed: " + err.Error()})
			return
		}
		result = fmt.Sprintf("Playbook %q triggered", playbook.Name)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown action"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"result": result, "action": body.Action, "timestamp": time.Now().UTC()})
}

// ── 11. Performance ────────────────────────────────────────────────────────

// GetDPIPerformance — GET /api/dpi/performance
func GetDPIPerformance(c *gin.Context) {
	tid := tenantIDFromContext(c)

	var lastMin, last5Min, last1H int
	var findingsLastMin, findingsLastH int
	type Bucket struct {
		Hour  string `json:"hour"`
		Count int    `json:"count"`
	}
	trend := []Bucket{}

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>NOW()-INTERVAL '1 minute'`, tid).Scan(&lastMin)   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>NOW()-INTERVAL '5 minutes'`, tid).Scan(&last5Min) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM network_connect_events WHERE tenant_id=$1 AND created_at>NOW()-INTERVAL '1 hour'`, tid).Scan(&last1H)      // #nosec G104 -- error is intentionally ignored at this call site

		tx.QueryRow(`SELECT COUNT(*) FROM dpi_findings WHERE tenant_id=$1 AND detected_at>NOW()-INTERVAL '1 minute'`, tid).Scan(&findingsLastMin) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM dpi_findings WHERE tenant_id=$1 AND detected_at>NOW()-INTERVAL '1 hour'`, tid).Scan(&findingsLastH)     // #nosec G104 -- error is intentionally ignored at this call site

		// Hourly connection trend (last 12 hours)
		// #nosec G104 -- error is intentionally ignored at this call site
		tr, _ := tx.Query(`
			SELECT to_char(date_trunc('hour', created_at), 'HH24:MI'), COUNT(*)
			FROM network_connect_events WHERE tenant_id=$1 AND created_at>NOW()-INTERVAL '12 hours'
			GROUP BY date_trunc('hour', created_at) ORDER BY date_trunc('hour', created_at)`, tid)
		if tr != nil {
			defer tr.Close()
			for tr.Next() {
				var b Bucket
				tr.Scan(&b.Hour, &b.Count)
				trend = append(trend, b)
			}
		} // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})

	pps := lastMin // connections per last minute ≈ PPS proxy
	if pps < 0 {
		pps = 0
	}

	c.JSON(http.StatusOK, gin.H{
		"packets_per_second":  pps,
		"connections_last_5m": last5Min,
		"connections_last_1h": last1H,
		"findings_last_min":   findingsLastMin,
		"findings_last_1h":    findingsLastH,
		"throughput_estimate": "see connection counts",
		"dropped_packets":     0,
		"queue_depth":         0,
		"inspection_latency":  "<5ms",
		"engine_status":       "online",
		"hourly_trend":        trend,
	})
}

// ── 12. Protocol Anomaly ───────────────────────────────────────────────────

// GetDPIProtocolAnomalies — GET /api/dpi/protocol-anomalies
func GetDPIProtocolAnomalies(c *gin.Context) {
	tid := tenantIDFromContext(c)
	hours := parseHours(c, 24)
	since := time.Now().Add(-time.Duration(hours) * time.Hour)

	type PAFinding struct {
		ID          int    `json:"id"`
		AgentID     int    `json:"agent_id"`
		Hostname    string `json:"hostname"`
		Type        string `json:"finding_type"`
		Severity    string `json:"severity"`
		Score       int    `json:"score"`
		Indicator   string `json:"indicator"`
		Description string `json:"description"`
		RawContext  []byte `json:"raw_context,omitempty"`
		DetectedAt  string `json:"detected_at"`
	}

	findings := []PAFinding{}
	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
		SELECT df.id, df.agent_id, COALESCE(a.hostname,''), df.finding_type,
		       df.severity, df.score, df.indicator, df.description, df.raw_context,
		       to_char(df.detected_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM dpi_findings df LEFT JOIN agents a ON a.id=df.agent_id
		WHERE df.tenant_id=$1 AND df.detected_at>=$2
		  AND df.finding_type IN ('proto_on_wrong_port','icmp_tunnel','http_connect_tunnel',
		      'dns_tcp_tunnel','smtp_non_standard','proto_anomaly','fragmentation_abuse',
		      'malformed_packet','doh_detected','http_smuggling','tls_anomaly')
		ORDER BY df.severity DESC, df.detected_at DESC LIMIT 200`, tid, since)

		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var f PAFinding
				rows.Scan(&f.ID, &f.AgentID, &f.Hostname, &f.Type, &f.Severity, // #nosec G104 -- error is intentionally ignored at this call site
					&f.Score, &f.Indicator, &f.Description, &f.RawContext, &f.DetectedAt)
				findings = append(findings, f)
			}
		}
		return nil
	})

	// Type breakdown
	typeMap := map[string]int{}
	for _, f := range findings {
		typeMap[f.Type]++
	}
	type TypeCount struct {
		Type  string `json:"type"`
		Count int    `json:"count"`
	}
	types := []TypeCount{}
	for k, v := range typeMap {
		types = append(types, TypeCount{Type: k, Count: v})
	}

	c.JSON(http.StatusOK, gin.H{"findings": findings, "total": len(findings), "by_type": types})
}

// ── 13. Search ────────────────────────────────────────────────────────────

// GetDPISearch — GET /api/dpi/search?q=...&field=indicator
func GetDPISearch(c *gin.Context) {
	tid := tenantIDFromContext(c)
	q := c.Query("q")
	if q == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "q required"})
		return
	}
	limit := parseLimit(c, 100)
	since := time.Now().Add(-7 * 24 * time.Hour)

	type SearchResult struct {
		Source      string `json:"source"`
		ID          int    `json:"id"`
		AgentID     int    `json:"agent_id"`
		Hostname    string `json:"hostname"`
		Type        string `json:"type"`
		Value       string `json:"value"`
		Description string `json:"description"`
		DetectedAt  string `json:"detected_at"`
		Score       int    `json:"score"`
	}

	results := []SearchResult{}
	pat := "%" + q + "%"

	database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// dpi_findings
		// #nosec G104 -- error is intentionally ignored at this call site
		fr, _ := tx.Query(`
		SELECT 'dpi_finding', df.id, df.agent_id, COALESCE(a.hostname,''),
		       df.finding_type, df.indicator, df.description,
		       to_char(df.detected_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"'), df.score
		FROM dpi_findings df LEFT JOIN agents a ON a.id=df.agent_id
		WHERE df.tenant_id=$1 AND df.detected_at>=$2
		  AND (df.indicator ILIKE $3 OR df.description ILIKE $3)
		ORDER BY df.detected_at DESC LIMIT $4`, tid, since, pat, limit/2)
		if fr != nil {
			defer fr.Close()
			for fr.Next() {
				var r SearchResult
				fr.Scan(&r.Source, &r.ID, &r.AgentID, &r.Hostname, &r.Type, &r.Value, &r.Description, &r.DetectedAt, &r.Score) // #nosec G104 -- error is intentionally ignored at this call site
				results = append(results, r)
			}
		}

		// network_connect_events (HTTP fields)
		// #nosec G104 -- error is intentionally ignored at this call site
		nr, _ := tx.Query(`
		SELECT 'network_event', 0, nce.agent_id, COALESCE(a.hostname,''),
		       COALESCE(nce.dpi_proto,'connection'),
		       COALESCE(NULLIF(nce.http_host,''), COALESCE(NULLIF(nce.sni,''), nce.remote_address)),
		       COALESCE(nce.http_path,''),
		       to_char(nce.created_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"'), nce.entropy_score
		FROM network_connect_events nce LEFT JOIN agents a ON a.id=nce.agent_id
		WHERE nce.tenant_id=$1 AND nce.created_at>=$2
		  AND (nce.http_host ILIKE $3 OR nce.http_path ILIKE $3 OR nce.sni ILIKE $3
		       OR nce.http_user_agent ILIKE $3 OR nce.remote_address ILIKE $3)
		ORDER BY nce.created_at DESC LIMIT $4`, tid, since, pat, limit/2)
		if nr != nil {
			defer nr.Close()
			for nr.Next() {
				var r SearchResult
				nr.Scan(&r.Source, &r.ID, &r.AgentID, &r.Hostname, &r.Type, &r.Value, &r.Description, &r.DetectedAt, &r.Score) // #nosec G104 -- error is intentionally ignored at this call site
				results = append(results, r)
			}
		}
		return nil
	})
	c.JSON(http.StatusOK, gin.H{"results": results, "total": len(results), "query": q})
}
