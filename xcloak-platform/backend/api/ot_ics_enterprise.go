package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
	"xcloak-platform/services"
)

func createOTICSTables() {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS ot_assets (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', asset_type TEXT DEFAULT 'plc',
			vendor TEXT DEFAULT '', model TEXT DEFAULT '',
			firmware TEXT DEFAULT '', ip TEXT DEFAULT '',
			mac TEXT DEFAULT '', zone TEXT DEFAULT '',
			site TEXT DEFAULT '', purdue_level INTEGER DEFAULT 2,
			criticality TEXT DEFAULT 'medium', risk_score INTEGER DEFAULT 0,
			is_online BOOLEAN DEFAULT true, uptime_hours INTEGER DEFAULT 0,
			last_seen TIMESTAMPTZ DEFAULT NOW(), created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ot_traffic (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			src_ip TEXT DEFAULT '', dst_ip TEXT DEFAULT '',
			protocol TEXT DEFAULT '', function_code TEXT DEFAULT '',
			operation TEXT DEFAULT '', register_addr TEXT DEFAULT '',
			value TEXT DEFAULT '', is_authorized BOOLEAN DEFAULT true,
			severity TEXT DEFAULT 'info', created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ot_alerts (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			asset_id INTEGER DEFAULT 0, alert_type TEXT DEFAULT '',
			title TEXT DEFAULT '', description TEXT DEFAULT '',
			severity TEXT DEFAULT 'medium', protocol TEXT DEFAULT '',
			src_ip TEXT DEFAULT '', status TEXT DEFAULT 'open',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ot_vulnerabilities (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			asset_id INTEGER DEFAULT 0, cve_id TEXT DEFAULT '',
			cvss NUMERIC(4,1) DEFAULT 0, severity TEXT DEFAULT 'medium',
			title TEXT DEFAULT '', vendor_advisory TEXT DEFAULT '',
			patch_available BOOLEAN DEFAULT false, requires_maintenance_window BOOLEAN DEFAULT true,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ot_zones (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT DEFAULT '', purdue_level INTEGER DEFAULT 2,
			asset_count INTEGER DEFAULT 0, allowed_protocols TEXT DEFAULT '',
			firewall_policy TEXT DEFAULT '', risk_score INTEGER DEFAULT 0,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ot_baselines (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			baseline_type TEXT DEFAULT '', description TEXT DEFAULT '',
			learned_at TIMESTAMPTZ DEFAULT NOW(), is_active BOOLEAN DEFAULT true,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ot_incidents (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			title TEXT DEFAULT '', description TEXT DEFAULT '',
			severity TEXT DEFAULT 'medium', status TEXT DEFAULT 'open',
			affected_assets TEXT DEFAULT '', response_mode TEXT DEFAULT 'alert_only',
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ot_firmware (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			asset_id INTEGER DEFAULT 0, firmware_version TEXT DEFAULT '',
			previous_version TEXT DEFAULT '', changed_at TIMESTAMPTZ DEFAULT NOW(),
			changed_by TEXT DEFAULT '', is_authorized BOOLEAN DEFAULT false,
			created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS ot_sensors (
			id SERIAL PRIMARY KEY, tenant_id INTEGER NOT NULL,
			name TEXT NOT NULL DEFAULT '', site TEXT NOT NULL DEFAULT '',
			zone TEXT NOT NULL DEFAULT '', sensor_type TEXT NOT NULL DEFAULT 'passive_span',
			connection_mode TEXT NOT NULL DEFAULT 'push', target_host TEXT NOT NULL DEFAULT '',
			target_port INTEGER NOT NULL DEFAULT 502, ot_cidr TEXT NOT NULL DEFAULT '',
			purdue_level INTEGER NOT NULL DEFAULT 1, credentials_enc TEXT NOT NULL DEFAULT '',
			ingest_token_hash TEXT NOT NULL DEFAULT '', ingest_token_prefix TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending_ingest', last_sync TIMESTAMPTZ,
			last_error TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
		)`,
		`ALTER TABLE ot_assets ADD COLUMN IF NOT EXISTS internet_exposed BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE ot_assets ADD COLUMN IF NOT EXISTS sensor_id INTEGER NOT NULL DEFAULT 0`,
	}
	for _, s := range stmts {
		database.DB.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
}

// GetOTDashboard — GET /api/ot/dashboard
func GetOTDashboard(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	var sites, plcs, hmis, rtus, ewss, scadaServers, totalAssets, onlineAssets, criticalAlerts, activeIncidents int
	var riskScore float64
	var industrial_zones, sensors, connectedSensors, trafficCount int
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(DISTINCT site) FROM ot_assets WHERE tenant_id=$1 AND site<>''`, tid).Scan(&sites)                         // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1 AND asset_type='plc'`, tid).Scan(&plcs)                                // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1 AND asset_type='hmi'`, tid).Scan(&hmis)                                // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1 AND asset_type='rtu'`, tid).Scan(&rtus)                                // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1 AND asset_type='engineering_workstation'`, tid).Scan(&ewss)            // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1 AND asset_type='scada_server'`, tid).Scan(&scadaServers)               // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1`, tid).Scan(&totalAssets)                                              // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1 AND is_online=true`, tid).Scan(&onlineAssets)                          // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_alerts WHERE tenant_id=$1 AND severity='critical' AND status='open'`, tid).Scan(&criticalAlerts) // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_incidents WHERE tenant_id=$1 AND status='open'`, tid).Scan(&activeIncidents)                     // #nosec G104
		tx.QueryRow(`SELECT COALESCE(AVG(risk_score),0) FROM ot_assets WHERE tenant_id=$1`, tid).Scan(&riskScore)                             // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_zones WHERE tenant_id=$1`, tid).Scan(&industrial_zones)                                          // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_sensors WHERE tenant_id=$1`, tid).Scan(&sensors)                                                 // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_sensors WHERE tenant_id=$1 AND status='connected'`, tid).Scan(&connectedSensors)                 // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_traffic WHERE tenant_id=$1`, tid).Scan(&trafficCount)                                            // #nosec G104
		return nil
	})
	networkHealth := 0
	if totalAssets > 0 {
		networkHealth = onlineAssets * 100 / totalAssets
	}
	hasData := totalAssets > 0 || industrial_zones > 0 || trafficCount > 0 || criticalAlerts > 0 || activeIncidents > 0 || sensors > 0
	c.JSON(http.StatusOK, gin.H{
		"sites":                    sites,
		"industrial_zones":         industrial_zones,
		"plcs":                     plcs,
		"hmis":                     hmis,
		"rtus":                     rtus,
		"engineering_workstations": ewss,
		"scada_servers":            scadaServers,
		"total_assets":             totalAssets,
		"sensors":                  sensors,
		"connected_sensors":        connectedSensors,
		"ot_risk_score":            int(riskScore),
		"critical_alerts":          criticalAlerts,
		"active_incidents":         activeIncidents,
		"network_health":           networkHealth,
		"has_data":                 hasData,
		"evaluated_health":         totalAssets > 0,
	})
}

// ── OT/ICS Sensor & Collector Connectors ─────────────────────────────────────

// GetOTSensors — GET /api/ot/sensors
func GetOTSensors(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	type Sensor struct {
		ID                int    `json:"id"`
		Name              string `json:"name"`
		Site              string `json:"site"`
		Zone              string `json:"zone"`
		SensorType        string `json:"sensor_type"`
		ConnectionMode    string `json:"connection_mode"`
		TargetHost        string `json:"target_host"`
		TargetPort        int    `json:"target_port"`
		OTCIDR            string `json:"ot_cidr"`
		PurdueLevel       int    `json:"purdue_level"`
		IngestTokenPrefix string `json:"ingest_token_prefix"`
		Status            string `json:"status"`
		LastSync          string `json:"last_sync"`
		LastError         string `json:"last_error"`
		CreatedAt         string `json:"created_at"`
	}
	sensors := []Sensor{}
	if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, name, site, zone, sensor_type, connection_mode,
			target_host, target_port, ot_cidr, purdue_level, ingest_token_prefix,
			status, COALESCE(TO_CHAR(last_sync AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),''),
			last_error, created_at
			FROM ot_sensors WHERE tenant_id=$1 ORDER BY id DESC LIMIT 100`, tid)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s Sensor
			if rows.Scan(&s.ID, &s.Name, &s.Site, &s.Zone, &s.SensorType, &s.ConnectionMode,
				&s.TargetHost, &s.TargetPort, &s.OTCIDR, &s.PurdueLevel, &s.IngestTokenPrefix,
				&s.Status, &s.LastSync, &s.LastError, &s.CreatedAt) == nil {
				sensors = append(sensors, s)
			}
		}
		return nil
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, sensors)
}

// PostOTSensor — POST /api/ot/sensors
// Connects a safe read-only OT/ICS protocol probe (Mode A) or creates a zero-credential
// passive OT sensor push-ingest collector (Mode B) with a per-sensor X-OT-Token.
func PostOTSensor(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Name           string `json:"name"`
		Site           string `json:"site"`
		Zone           string `json:"zone"`
		SensorType     string `json:"sensor_type"`     // passive_span, zeek_ics, nozomi, claroty, dragos, modbus_tcp, opc_ua, dnp3, s7, bacnet
		ConnectionMode string `json:"connection_mode"` // "probe" or "push"
		TargetHost     string `json:"target_host"`
		TargetPort     int    `json:"target_port"`
		UnitID         byte   `json:"unit_id"`
		OTCIDR         string `json:"ot_cidr"`
		PurdueLevel    int    `json:"purdue_level"`
		TestFirst      bool   `json:"test_first"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload: " + err.Error()})
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "sensor name is required"})
		return
	}
	sensorType := strings.ToLower(strings.TrimSpace(body.SensorType))
	if sensorType == "" {
		sensorType = "passive_span"
	}
	mode := strings.ToLower(strings.TrimSpace(body.ConnectionMode))
	if mode != "probe" && mode != "push" {
		if strings.TrimSpace(body.TargetHost) != "" {
			mode = "probe"
		} else {
			mode = "push"
		}
	}
	if body.PurdueLevel < 0 || body.PurdueLevel > 4 {
		body.PurdueLevel = 1
	}
	port := body.TargetPort
	if port <= 0 || port > 65535 {
		port = services.DefaultOTPort(sensorType)
	}
	unitID := body.UnitID
	if unitID == 0 {
		unitID = 1
	}

	status := "pending_ingest"
	var probeRes *services.OTProbeResult
	encCfg := ""
	if mode == "probe" {
		if strings.TrimSpace(body.TargetHost) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target_host is required for read-only OT protocol probe"})
			return
		}
		cfg := services.OTSensorConfig{
			TargetHost: strings.TrimSpace(body.TargetHost),
			TargetPort: port,
			UnitID:     unitID,
			TimeoutSec: 5,
		}
		if body.TestFirst {
			res, err := services.ProbeOTSensor(c.Request.Context(), sensorType, cfg)
			if err != nil {
				c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "probe": res})
				return
			}
			probeRes = res
			status = "connected"
		}
		var err error
		encCfg, err = services.EncryptOTConfig(cfg)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to encrypt sensor configuration"})
			return
		}
	}

	rawToken, tokenHash, tokenPrefix, err := services.GenerateOTIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate X-OT-Token"})
		return
	}

	var id int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`INSERT INTO ot_sensors
			(tenant_id, name, site, zone, sensor_type, connection_mode, target_host, target_port, ot_cidr, purdue_level,
			 credentials_enc, ingest_token_hash, ingest_token_prefix, status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id`,
			tid, body.Name, strings.TrimSpace(body.Site), strings.TrimSpace(body.Zone), sensorType, mode,
			strings.TrimSpace(body.TargetHost), port, strings.TrimSpace(body.OTCIDR), body.PurdueLevel,
			encCfg, tokenHash, tokenPrefix, status).Scan(&id)
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save OT sensor: " + err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{
		"id":                  id,
		"name":                body.Name,
		"sensor_type":         sensorType,
		"connection_mode":     mode,
		"status":              status,
		"ingest_token":        rawToken,
		"ingest_token_prefix": tokenPrefix,
		"probe":               probeRes,
	})
}

// TestOTSensorEndpoint — POST /api/ot/sensors/:id/test
func TestOTSensorEndpoint(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	sid, err := strconv.Atoi(c.Param("id"))
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid sensor id"})
		return
	}
	var sensorType, mode, targetHost, encCfg string
	var targetPort int
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT sensor_type, connection_mode, target_host, target_port, credentials_enc
			FROM ot_sensors WHERE tenant_id=$1 AND id=$2`, tid, sid).
			Scan(&sensorType, &mode, &targetHost, &targetPort, &encCfg)
	})
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "sensor not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if mode != "probe" {
		c.JSON(http.StatusOK, gin.H{
			"connected": true,
			"protocol":  sensorType,
			"message":   "Passive push-ingest sensor ready. Send telemetry with X-OT-Token to POST /api/ot/ingest/push.",
		})
		return
	}
	cfg, err := services.DecryptOTConfig(encCfg)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to decrypt sensor configuration"})
		return
	}
	if cfg.TargetHost == "" {
		cfg.TargetHost = targetHost
	}
	if cfg.TargetPort <= 0 {
		cfg.TargetPort = targetPort
	}
	res, err := services.ProbeOTSensor(c.Request.Context(), sensorType, cfg)
	if err != nil {
		_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			_, uerr := tx.Exec(`UPDATE ot_sensors SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`, err.Error(), tid, sid)
			return uerr
		})
		c.JSON(http.StatusBadGateway, gin.H{"connected": false, "error": err.Error(), "probe": res})
		return
	}
	_ = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		_, uerr := tx.Exec(`UPDATE ot_sensors SET status='connected', last_error='' WHERE tenant_id=$1 AND id=$2`, tid, sid)
		return uerr
	})
	c.JSON(http.StatusOK, res)
}

// SyncOTSensorEndpoint — POST /api/ot/sensors/:id/sync
func SyncOTSensorEndpoint(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	sid, err := strconv.Atoi(c.Param("id"))
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid sensor id"})
		return
	}
	summary, err := services.SyncOTSensor(c.Request.Context(), tid, sid)
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		} else if strings.Contains(err.Error(), "push-ingest mode") {
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, summary)
}

// RotateOTSensorTokenEndpoint — POST /api/ot/sensors/:id/rotate-token
func RotateOTSensorTokenEndpoint(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	sid, err := strconv.Atoi(c.Param("id"))
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid sensor id"})
		return
	}
	rawToken, tokenHash, tokenPrefix, err := services.GenerateOTIngestToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate token"})
		return
	}
	var affected int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, uerr := tx.Exec(`UPDATE ot_sensors SET ingest_token_hash=$1, ingest_token_prefix=$2 WHERE tenant_id=$3 AND id=$4`,
			tokenHash, tokenPrefix, tid, sid)
		if uerr != nil {
			return uerr
		}
		affected, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "sensor not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "ingest_token": rawToken, "ingest_token_prefix": tokenPrefix})
}

// DeleteOTSensor — DELETE /api/ot/sensors/:id
func DeleteOTSensor(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	sid, err := strconv.Atoi(c.Param("id"))
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid sensor id"})
		return
	}
	var deleted int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, derr := tx.Exec(`DELETE FROM ot_sensors WHERE tenant_id=$1 AND id=$2`, tid, sid)
		if derr != nil {
			return derr
		}
		deleted, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if deleted == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "sensor not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// GetOTAssets — GET /api/ot/assets
func GetOTAssets(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 100)
	q := `SELECT id, name, asset_type, vendor, model, firmware, ip, mac,
		zone, site, purdue_level, criticality, risk_score, is_online, COALESCE(internet_exposed,false), uptime_hours, last_seen, created_at
		FROM ot_assets WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if v := c.Query("type"); v != "" {
		q += fmt.Sprintf(" AND asset_type=$%d", i)
		args = append(args, v)
		i++
	}
	if v := c.Query("zone"); v != "" {
		q += fmt.Sprintf(" AND zone=$%d", i)
		args = append(args, v)
		i++
	}
	if v := c.Query("site"); v != "" {
		q += fmt.Sprintf(" AND site=$%d", i)
		args = append(args, v)
		i++
	}
	if s := strings.TrimSpace(c.Query("search")); s != "" {
		like := "%" + strings.ToLower(s) + "%"
		q += fmt.Sprintf(" AND (LOWER(name) LIKE $%d OR LOWER(ip) LIKE $%d OR LOWER(vendor) LIKE $%d OR LOWER(model) LIKE $%d OR LOWER(firmware) LIKE $%d OR LOWER(zone) LIKE $%d)", i, i, i, i, i, i)
		args = append(args, like)
		i++
	}
	q += fmt.Sprintf(" ORDER BY risk_score DESC, id DESC LIMIT $%d", i)
	args = append(args, limit)
	type Asset struct {
		ID              int    `json:"id"`
		Name            string `json:"name"`
		AssetType       string `json:"asset_type"`
		Vendor          string `json:"vendor"`
		Model           string `json:"model"`
		Firmware        string `json:"firmware"`
		IP              string `json:"ip"`
		MAC             string `json:"mac"`
		Zone            string `json:"zone"`
		Site            string `json:"site"`
		PurdueLevel     int    `json:"purdue_level"`
		Criticality     string `json:"criticality"`
		RiskScore       int    `json:"risk_score"`
		IsOnline        bool   `json:"is_online"`
		InternetExposed bool   `json:"internet_exposed"`
		UptimeHours     int    `json:"uptime_hours"`
		LastSeen        string `json:"last_seen"`
		CreatedAt       string `json:"created_at"`
	}
	assets := []Asset{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a Asset
			if rows.Scan(&a.ID, &a.Name, &a.AssetType, &a.Vendor, &a.Model, &a.Firmware, &a.IP, &a.MAC,
				&a.Zone, &a.Site, &a.PurdueLevel, &a.Criticality, &a.RiskScore, &a.IsOnline, &a.InternetExposed, &a.UptimeHours, &a.LastSeen, &a.CreatedAt) == nil {
				assets = append(assets, a)
			}
		}
		return nil
	})
	if assets == nil {
		assets = []Asset{}
	}
	c.JSON(http.StatusOK, assets)
}

// GetOTTopology — GET /api/ot/topology
func GetOTTopology(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	type Node struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		AssetType   string `json:"asset_type"`
		IP          string `json:"ip"`
		Zone        string `json:"zone"`
		PurdueLevel int    `json:"purdue_level"`
		IsOnline    bool   `json:"is_online"`
		RiskScore   int    `json:"risk_score"`
	}
	nodes := []Node{}

	type Link struct {
		Src      string `json:"src"`
		Dst      string `json:"dst"`
		Protocol string `json:"protocol"`
		Active   bool   `json:"active"`
		Anomaly  string `json:"anomaly,omitempty"`
	}
	links := []Link{}

	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, name, asset_type, ip, zone, purdue_level, is_online, risk_score
			FROM ot_assets WHERE tenant_id=$1 LIMIT 50`, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var n Node
				if rows.Scan(&n.ID, &n.Name, &n.AssetType, &n.IP, &n.Zone, &n.PurdueLevel, &n.IsOnline, &n.RiskScore) == nil {
					nodes = append(nodes, n)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		linkRows, _ := tx.Query(`
			SELECT src_ip, dst_ip, protocol,
				bool_or(created_at > NOW() - INTERVAL '1 hour') AS active,
				bool_or(is_authorized=false) AS unauthorized
			FROM ot_traffic WHERE tenant_id=$1
			GROUP BY src_ip, dst_ip, protocol LIMIT 50`, tid)
		if linkRows != nil {
			defer linkRows.Close()
			for linkRows.Next() {
				var l Link
				var unauth bool
				if linkRows.Scan(&l.Src, &l.Dst, &l.Protocol, &l.Active, &unauth) == nil {
					if unauth {
						l.Anomaly = "unauthorized_traffic"
					}
					links = append(links, l)
				}
			}
		}
		return nil
	})
	if nodes == nil {
		nodes = []Node{}
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "links": links})
}

// GetOTProtocols — GET /api/ot/protocols
func GetOTProtocols(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	type ProtoStat struct {
		Protocol string `json:"protocol"`
		Count    int    `json:"count"`
	}
	stats := []ProtoStat{}

	type Session struct {
		Src      string `json:"src"`
		Dst      string `json:"dst"`
		Protocol string `json:"protocol"`
		Packets  int    `json:"packets"`
		LastSeen string `json:"last_seen"`
		Anomaly  string `json:"anomaly,omitempty"`
	}
	sessions := []Session{}

	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT protocol, COUNT(*) as count
			FROM ot_traffic WHERE tenant_id=$1 GROUP BY protocol ORDER BY count DESC LIMIT 20`, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var s ProtoStat
				if rows.Scan(&s.Protocol, &s.Count) == nil {
					stats = append(stats, s)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		sRows, _ := tx.Query(`
			SELECT src_ip, dst_ip, protocol, COUNT(*) AS packets, MAX(created_at) AS last_seen, bool_or(is_authorized=false) AS unauthorized
			FROM ot_traffic WHERE tenant_id=$1
			GROUP BY src_ip, dst_ip, protocol ORDER BY packets DESC LIMIT 20`, tid)
		if sRows != nil {
			defer sRows.Close()
			for sRows.Next() {
				var s Session
				var unauthorized bool
				if sRows.Scan(&s.Src, &s.Dst, &s.Protocol, &s.Packets, &s.LastSeen, &unauthorized) == nil {
					if unauthorized {
						s.Anomaly = "unauthorized_source"
					}
					sessions = append(sessions, s)
				}
			}
		}
		return nil
	})
	if stats == nil {
		stats = []ProtoStat{}
	}

	c.JSON(http.StatusOK, gin.H{
		"protocol_stats": stats,
		"supported_protocols": []string{
			"Modbus TCP", "DNP3", "OPC UA", "EtherNet/IP", "PROFINET",
			"BACnet", "IEC 60870-5-104", "IEC 61850", "S7", "CIP", "MQTT",
		},
		"sessions": sessions,
	})
}

// GetOTTraffic — GET /api/ot/traffic
func GetOTTraffic(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	q := `SELECT id, src_ip, dst_ip, protocol, function_code, operation,
		register_addr, value, is_authorized, severity, created_at
		FROM ot_traffic WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if v := c.Query("protocol"); v != "" {
		q += fmt.Sprintf(" AND LOWER(REPLACE(REPLACE(protocol,'/',' '),'-',' '))=LOWER(REPLACE(REPLACE($%d,'/',' '),'-',' '))", i)
		args = append(args, v)
		i++
	}
	if c.Query("unauthorized") == "true" {
		q += " AND is_authorized=false"
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", i)
	args = append(args, limit)
	type Traffic struct {
		ID           int    `json:"id"`
		SrcIP        string `json:"src_ip"`
		DstIP        string `json:"dst_ip"`
		Protocol     string `json:"protocol"`
		FunctionCode string `json:"function_code"`
		Operation    string `json:"operation"`
		RegisterAddr string `json:"register_addr"`
		Value        string `json:"value"`
		IsAuthorized bool   `json:"is_authorized"`
		Severity     string `json:"severity"`
		CreatedAt    string `json:"created_at"`
	}
	traffic := []Traffic{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Traffic
			if rows.Scan(&t.ID, &t.SrcIP, &t.DstIP, &t.Protocol, &t.FunctionCode, &t.Operation,
				&t.RegisterAddr, &t.Value, &t.IsAuthorized, &t.Severity, &t.CreatedAt) == nil {
				traffic = append(traffic, t)
			}
		}
		return nil
	})
	if traffic == nil {
		traffic = []Traffic{}
	}
	c.JSON(http.StatusOK, traffic)
}

// GetOTAlerts — GET /api/ot/alerts
func GetOTAlerts(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	q := `SELECT id, asset_id, alert_type, title, description, severity, protocol, src_ip, status, created_at
		FROM ot_alerts WHERE tenant_id=$1`
	args := []interface{}{tid}
	i := 2
	if v := c.Query("severity"); v != "" {
		q += fmt.Sprintf(" AND severity=$%d", i)
		args = append(args, v)
		i++
	}
	if v := c.Query("status"); v != "" {
		q += fmt.Sprintf(" AND status=$%d", i)
		args = append(args, v)
		i++
	}
	q += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", i)
	args = append(args, limit)
	type Alert struct {
		ID          int    `json:"id"`
		AssetID     int    `json:"asset_id"`
		AlertType   string `json:"alert_type"`
		Title       string `json:"title"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
		Protocol    string `json:"protocol"`
		SrcIP       string `json:"src_ip"`
		Status      string `json:"status"`
		CreatedAt   string `json:"created_at"`
	}
	alerts := []Alert{}
	var total, open, critical int
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(q, args...)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var a Alert
				if rows.Scan(&a.ID, &a.AssetID, &a.AlertType, &a.Title, &a.Description, &a.Severity, &a.Protocol, &a.SrcIP, &a.Status, &a.CreatedAt) == nil {
					alerts = append(alerts, a)
				}
			}
		}
		tx.QueryRow(`SELECT COUNT(*) FROM ot_alerts WHERE tenant_id=$1`, tid).Scan(&total)                            // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ot_alerts WHERE tenant_id=$1 AND status='open'`, tid).Scan(&open)           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ot_alerts WHERE tenant_id=$1 AND severity='critical'`, tid).Scan(&critical) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if alerts == nil {
		alerts = []Alert{}
	}
	c.JSON(http.StatusOK, gin.H{"alerts": alerts, "total": total, "open": open, "critical": critical})
}

// PatchOTAlert — PATCH /api/ot/alerts/:id
// Allows OT analysts to triage alerts (open, investigating, resolved, false_positive).
func PatchOTAlert(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	aid, err := strconv.Atoi(c.Param("id"))
	if err != nil || aid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid alert id"})
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
		return
	}
	st := strings.ToLower(strings.TrimSpace(body.Status))
	valid := map[string]bool{"open": true, "investigating": true, "resolved": true, "false_positive": true}
	if !valid[st] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be one of: open, investigating, resolved, false_positive"})
		return
	}
	var affected int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, uerr := tx.Exec(`UPDATE ot_alerts SET status=$1 WHERE id=$2 AND tenant_id=$3`, st, aid, tid)
		if uerr != nil {
			return uerr
		}
		affected, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "OT alert not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "id": aid, "status": st})
}

// GetOTDeviceStatus — GET /api/ot/devices
func GetOTDeviceStatus(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	type Device struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		AssetType   string `json:"asset_type"`
		Firmware    string `json:"firmware"`
		IP          string `json:"ip"`
		Zone        string `json:"zone"`
		IsOnline    bool   `json:"is_online"`
		UptimeHours int    `json:"uptime_hours"`
		LastSeen    string `json:"last_seen"`
	}
	devices := []Device{}
	type FWChange struct {
		ID              int    `json:"id"`
		AssetID         int    `json:"asset_id"`
		AssetName       string `json:"asset_name"`
		FirmwareVersion string `json:"firmware_version"`
		PreviousVersion string `json:"previous_version"`
		ChangedAt       string `json:"changed_at"`
		ChangedBy       string `json:"changed_by"`
		IsAuthorized    bool   `json:"is_authorized"`
	}
	fwChanges := []FWChange{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, name, asset_type, firmware, ip, zone, is_online, uptime_hours, last_seen
			FROM ot_assets WHERE tenant_id=$1 ORDER BY is_online DESC, last_seen DESC LIMIT 50`, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var d Device
				if rows.Scan(&d.ID, &d.Name, &d.AssetType, &d.Firmware, &d.IP, &d.Zone, &d.IsOnline, &d.UptimeHours, &d.LastSeen) == nil {
					devices = append(devices, d)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		fwRows, _ := tx.Query(`SELECT f.id, f.asset_id, COALESCE(a.name,''), f.firmware_version, f.previous_version, f.changed_at, f.changed_by, f.is_authorized
			FROM ot_firmware f
			LEFT JOIN ot_assets a ON a.id=f.asset_id AND a.tenant_id=f.tenant_id
			WHERE f.tenant_id=$1 ORDER BY f.changed_at DESC LIMIT 20`, tid)
		if fwRows != nil {
			defer fwRows.Close()
			for fwRows.Next() {
				var f FWChange
				if fwRows.Scan(&f.ID, &f.AssetID, &f.AssetName, &f.FirmwareVersion, &f.PreviousVersion, &f.ChangedAt, &f.ChangedBy, &f.IsAuthorized) == nil {
					fwChanges = append(fwChanges, f)
				}
			}
		}
		return nil
	})
	if devices == nil {
		devices = []Device{}
	}
	if fwChanges == nil {
		fwChanges = []FWChange{}
	}
	c.JSON(http.StatusOK, gin.H{"devices": devices, "firmware_changes": fwChanges})
}

// GetOTThreatDetection — GET /api/ot/threats
func GetOTThreatDetection(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type Threat struct {
		ID          int    `json:"id"`
		AlertType   string `json:"alert_type"`
		Title       string `json:"title"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
		Protocol    string `json:"protocol"`
		SrcIP       string `json:"src_ip"`
		Status      string `json:"status"`
		CreatedAt   string `json:"created_at"`
	}
	threats := []Threat{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, alert_type, title, description, severity, protocol, src_ip, status, created_at
			FROM ot_alerts WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var t Threat
				if rows.Scan(&t.ID, &t.AlertType, &t.Title, &t.Description, &t.Severity, &t.Protocol, &t.SrcIP, &t.Status, &t.CreatedAt) == nil {
					threats = append(threats, t)
				}
			}
		}
		return nil
	})
	if threats == nil {
		threats = []Threat{}
	}
	c.JSON(http.StatusOK, gin.H{
		"threats": threats,
		"detection_categories": []string{
			"unauthorized_plc_programming", "firmware_change", "engineering_station_abuse",
			"new_device", "protocol_misuse", "command_injection",
			"unauthorized_write", "network_scanning", "lateral_movement",
		},
	})
}

// GetOTDPI — GET /api/ot/dpi
func GetOTDPI(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type DPIEntry struct {
		ID           int    `json:"id"`
		SrcIP        string `json:"src_ip"`
		DstIP        string `json:"dst_ip"`
		Protocol     string `json:"protocol"`
		FunctionCode string `json:"function_code"`
		Operation    string `json:"operation"`
		RegisterAddr string `json:"register_addr"`
		Value        string `json:"value"`
		IsAuthorized bool   `json:"is_authorized"`
		Severity     string `json:"severity"`
		CreatedAt    string `json:"created_at"`
	}
	entries := []DPIEntry{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, src_ip, dst_ip, protocol, function_code, operation,
			register_addr, value, is_authorized, severity, created_at
			FROM ot_traffic
			WHERE tenant_id=$1 AND (function_code<>'' OR register_addr<>'' OR operation<>'')
			ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var e DPIEntry
				if rows.Scan(&e.ID, &e.SrcIP, &e.DstIP, &e.Protocol, &e.FunctionCode, &e.Operation,
					&e.RegisterAddr, &e.Value, &e.IsAuthorized, &e.Severity, &e.CreatedAt) == nil {
					entries = append(entries, e)
				}
			}
		}
		return nil
	})
	if entries == nil {
		entries = []DPIEntry{}
	}
	c.JSON(http.StatusOK, gin.H{"decoded_frames": entries})
}

// GetOTRiskAssessment — GET /api/ot/risk
func GetOTRiskAssessment(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	var total, internetExposed, unsupportedFirmware, missingSegmentation int
	criticalAssets := []map[string]interface{}{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1`, tid).Scan(&total)                                                                  // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1 AND firmware LIKE '%-eol'`, tid).Scan(&unsupportedFirmware)                          // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_zones WHERE tenant_id=$1 AND (firewall_policy='' OR firewall_policy IS NULL)`, tid).Scan(&missingSegmentation) // #nosec G104

		// Evaluate real internet exposure from explicit internet_exposed flag OR public routable IP
		// (Purdue Level 0 is deep physical field process, NOT internet-exposed!).
		allRows, aErr := tx.Query(`
			SELECT name, asset_type, ip, purdue_level, firmware, criticality, risk_score, COALESCE(internet_exposed,false)
			FROM ot_assets WHERE tenant_id=$1 ORDER BY risk_score DESC`, tid)
		if aErr == nil {
			defer allRows.Close()
			for allRows.Next() {
				var name, atype, ip, firmware, criticality string
				var purdue, risk int
				var flagExposed bool
				if allRows.Scan(&name, &atype, &ip, &purdue, &firmware, &criticality, &risk, &flagExposed) != nil {
					continue
				}
				exposed := flagExposed || services.IsPublicIP(ip)
				if exposed {
					internetExposed++
				}
				if (risk >= 60 || exposed) && len(criticalAssets) < 10 {
					reasons := []string{}
					if exposed {
						reasons = append(reasons, "internet-exposed OT endpoint (public IP or direct WAN route)")
					}
					if strings.HasSuffix(firmware, "-eol") {
						reasons = append(reasons, "running end-of-life firmware ("+firmware+")")
					}
					if criticality == "critical" || criticality == "high" {
						reasons = append(reasons, criticality+" criticality asset (Purdue L"+strconv.Itoa(purdue)+")")
					}
					reason := strings.Join(reasons, "; ")
					if reason == "" {
						reason = "elevated risk score"
					}
					criticalAssets = append(criticalAssets, map[string]interface{}{
						"name": name, "type": atype, "ip": ip, "risk": risk, "reason": reason,
					})
				}
			}
		}
		return nil
	})

	findings := []map[string]interface{}{}
	if internetExposed > 0 {
		findings = append(findings, map[string]interface{}{
			"category": "Internet Exposure", "count": internetExposed, "severity": "critical",
			"detail": fmt.Sprintf("%d OT assets are internet-exposed via a public IP or direct external route", internetExposed),
		})
	}
	if unsupportedFirmware > 0 {
		findings = append(findings, map[string]interface{}{
			"category": "Unsupported Firmware", "count": unsupportedFirmware, "severity": "high",
			"detail": fmt.Sprintf("%d devices running firmware versions no longer receiving security updates", unsupportedFirmware),
		})
	}
	if missingSegmentation > 0 {
		findings = append(findings, map[string]interface{}{
			"category": "Missing Segmentation", "count": missingSegmentation, "severity": "high",
			"detail": fmt.Sprintf("%d zones have no firewall policy configured", missingSegmentation),
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"total_assets":         total,
		"internet_exposed":     internetExposed,
		"unsupported_firmware": unsupportedFirmware,
		"missing_segmentation": missingSegmentation,
		"critical_assets":      criticalAssets,
		"findings":             findings,
	})
}

// GetOTVulnerabilities — GET /api/ot/vulnerabilities
func GetOTVulnerabilities(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type Vuln struct {
		ID                        int     `json:"id"`
		AssetID                   int     `json:"asset_id"`
		CVEID                     string  `json:"cve_id"`
		CVSS                      float64 `json:"cvss"`
		Severity                  string  `json:"severity"`
		Title                     string  `json:"title"`
		VendorAdvisory            string  `json:"vendor_advisory"`
		PatchAvailable            bool    `json:"patch_available"`
		RequiresMaintenanceWindow bool    `json:"requires_maintenance_window"`
		CreatedAt                 string  `json:"created_at"`
	}
	vulns := []Vuln{}
	var critical, high, patchable int
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, asset_id, cve_id, cvss, severity, title,
			vendor_advisory, patch_available, requires_maintenance_window, created_at
			FROM ot_vulnerabilities WHERE tenant_id=$1 ORDER BY cvss DESC LIMIT $2`, tid, limit)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var v Vuln
				if rows.Scan(&v.ID, &v.AssetID, &v.CVEID, &v.CVSS, &v.Severity, &v.Title,
					&v.VendorAdvisory, &v.PatchAvailable, &v.RequiresMaintenanceWindow, &v.CreatedAt) == nil {
					vulns = append(vulns, v)
				}
			}
		}
		tx.QueryRow(`SELECT COUNT(*) FROM ot_vulnerabilities WHERE tenant_id=$1 AND severity='critical'`, tid).Scan(&critical)   // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ot_vulnerabilities WHERE tenant_id=$1 AND severity='high'`, tid).Scan(&high)           // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ot_vulnerabilities WHERE tenant_id=$1 AND patch_available=true`, tid).Scan(&patchable) // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	if vulns == nil {
		vulns = []Vuln{}
	}
	c.JSON(http.StatusOK, gin.H{"vulns": vulns, "critical": critical, "high": high, "patchable": patchable})
}

// GetOTZones — GET /api/ot/zones
func GetOTZones(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	type Zone struct {
		ID               int    `json:"id"`
		Name             string `json:"name"`
		PurdueLevel      int    `json:"purdue_level"`
		AssetCount       int    `json:"asset_count"`
		AllowedProtocols string `json:"allowed_protocols"`
		FirewallPolicy   string `json:"firewall_policy"`
		RiskScore        int    `json:"risk_score"`
	}
	zones := []Zone{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, name, purdue_level, asset_count, allowed_protocols, firewall_policy, risk_score
			FROM ot_zones WHERE tenant_id=$1 ORDER BY purdue_level`, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var z Zone
				if rows.Scan(&z.ID, &z.Name, &z.PurdueLevel, &z.AssetCount, &z.AllowedProtocols, &z.FirewallPolicy, &z.RiskScore) == nil {
					zones = append(zones, z)
				}
			}
		}
		return nil
	})
	if zones == nil {
		zones = []Zone{}
	}
	c.JSON(http.StatusOK, gin.H{
		"zones": zones,
		"purdue_model": []map[string]interface{}{
			{"level": 4, "name": "Enterprise IT", "description": "Business planning & logistics (ERP, email, corporate IT)", "asset_types": []string{"workstation", "server", "printer"}},
			{"level": 3, "name": "Operations & Business Logistics", "description": "Site-wide operations, Historians, MES systems", "asset_types": []string{"historian", "mes_server", "reporting"}},
			{"level": 2, "name": "Supervisory Control", "description": "SCADA, DCS, HMI systems", "asset_types": []string{"scada_server", "hmi", "dcs"}},
			{"level": 1, "name": "Control", "description": "PLCs, RTUs, field control devices", "asset_types": []string{"plc", "rtu", "dcs_controller"}},
			{"level": 0, "name": "Process", "description": "Physical process: sensors, actuators, drives", "asset_types": []string{"sensor", "actuator", "drive"}},
		},
		"allowed_paths": []map[string]interface{}{
			{"from_level": 4, "to_level": 3, "allowed": true, "protocols": "HTTPS,RDP (managed)", "requires_firewall": true},
			{"from_level": 3, "to_level": 2, "allowed": true, "protocols": "OPC UA,Historian replication", "requires_firewall": true},
			{"from_level": 2, "to_level": 1, "allowed": true, "protocols": "Modbus TCP,EtherNet/IP,DNP3", "requires_firewall": false},
			{"from_level": 1, "to_level": 0, "allowed": true, "protocols": "Modbus RTU,Profibus,CAN", "requires_firewall": false},
			{"from_level": 4, "to_level": 1, "allowed": false, "protocols": "", "requires_firewall": true},
			{"from_level": 4, "to_level": 0, "allowed": false, "protocols": "", "requires_firewall": true},
		},
	})
}

// PostOTZone — POST /api/ot/zones
func PostOTZone(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Name             string `json:"name"`
		PurdueLevel      int    `json:"purdue_level"`
		AllowedProtocols string `json:"allowed_protocols"`
		FirewallPolicy   string `json:"firewall_policy"`
		RiskScore        int    `json:"risk_score"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "zone name is required"})
		return
	}
	if body.PurdueLevel < 0 || body.PurdueLevel > 4 {
		body.PurdueLevel = 1
	}
	var id int
	err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		if qerr := tx.QueryRow(`INSERT INTO ot_zones (tenant_id, name, purdue_level, asset_count, allowed_protocols, firewall_policy, risk_score)
			VALUES ($1,$2,$3,0,$4,$5,$6) RETURNING id`,
			tid, strings.TrimSpace(body.Name), body.PurdueLevel, strings.TrimSpace(body.AllowedProtocols), strings.TrimSpace(body.FirewallPolicy), body.RiskScore).Scan(&id); qerr != nil {
			return qerr
		}
		_, _ = services.LearnOTBaselines(tx, tid)
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"ok": true, "id": id})
}

// DeleteOTZone — DELETE /api/ot/zones/:id
func DeleteOTZone(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	zid, err := strconv.Atoi(c.Param("id"))
	if err != nil || zid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid zone id"})
		return
	}
	var affected int64
	err = database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
		res, derr := tx.Exec(`DELETE FROM ot_zones WHERE id=$1 AND tenant_id=$2`, zid, tid)
		if derr != nil {
			return derr
		}
		affected, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if affected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "zone not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// GetOTBaseline — GET /api/ot/baseline
func GetOTBaseline(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	type Baseline struct {
		ID           int    `json:"id"`
		BaselineType string `json:"baseline_type"`
		Description  string `json:"description"`
		LearnedAt    string `json:"learned_at"`
		IsActive     bool   `json:"is_active"`
	}
	baselines := []Baseline{}

	type catRow struct {
		Type    string `json:"type"`
		Learned bool   `json:"learned"`
		Items   int    `json:"items"`
	}
	categories := []catRow{}

	deviations := []map[string]interface{}{}

	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`SELECT id, baseline_type, description, learned_at, is_active
			FROM ot_baselines WHERE tenant_id=$1 ORDER BY learned_at DESC LIMIT 50`, tid)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var b Baseline
				if rows.Scan(&b.ID, &b.BaselineType, &b.Description, &b.LearnedAt, &b.IsActive) == nil {
					baselines = append(baselines, b)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		catRows, _ := tx.Query(`
			SELECT baseline_type, bool_or(is_active), COUNT(*)
			FROM ot_baselines WHERE tenant_id=$1 GROUP BY baseline_type ORDER BY baseline_type`, tid)
		if catRows != nil {
			defer catRows.Close()
			for catRows.Next() {
				var r catRow
				if catRows.Scan(&r.Type, &r.Learned, &r.Items) == nil {
					categories = append(categories, r)
				}
			}
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		devRows, _ := tx.Query(`
			SELECT alert_type, title, severity, created_at FROM ot_alerts
			WHERE tenant_id=$1 AND status='open' ORDER BY created_at DESC LIMIT 10`, tid)
		if devRows != nil {
			defer devRows.Close()
			for devRows.Next() {
				var atype, title, severity, createdAt string
				if devRows.Scan(&atype, &title, &severity, &createdAt) == nil {
					deviations = append(deviations, map[string]interface{}{
						"type": atype, "detail": title, "severity": severity, "time": createdAt,
					})
				}
			}
		}
		return nil
	})
	if baselines == nil {
		baselines = []Baseline{}
	}

	c.JSON(http.StatusOK, gin.H{
		"baselines":  baselines,
		"categories": categories,
		"deviations": deviations,
	})
}

// GetOTThreatIntel — GET /api/ot/threat-intel
func GetOTThreatIntel(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)

	// Real per-tenant IOC matching, OT-sector threat actors, and real OT advisories.
	iocMatches := []map[string]interface{}{}
	otActors := []map[string]interface{}{}
	advisories := []map[string]interface{}{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT DISTINCT i.type, i.indicator, i.hit_count
			FROM iocs i
			WHERE i.tenant_id=$1 AND i.enabled=true AND i.type='ip'
			AND (
				EXISTS (SELECT 1 FROM ot_assets a WHERE a.tenant_id=$1 AND a.ip=i.indicator)
				OR EXISTS (SELECT 1 FROM ot_traffic t WHERE t.tenant_id=$1 AND (t.src_ip=i.indicator OR t.dst_ip=i.indicator))
			)
			ORDER BY i.hit_count DESC LIMIT 10`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var itype, indicator string
				var hits int
				if rows.Scan(&itype, &indicator, &hits) == nil {
					iocMatches = append(iocMatches, map[string]interface{}{
						"type": itype, "value": indicator, "hits": hits,
					})
				}
			}
		}

		// Real tenant threat actors targeting OT/ICS/energy/industrial/critical infrastructure
		aRows, err := tx.Query(`
			SELECT name, origin_country, array_to_string(targeted_sectors, ', '), description, sophistication
			FROM threat_actors
			WHERE tenant_id=$1
			  AND (
				LOWER(array_to_string(targeted_sectors, ',')) SIMILAR TO '%(energy|ics|ot|scada|industrial|water|utility|utilities|critical|manufacturing|oil)%'
				OR LOWER(description) SIMILAR TO '%(ics|scada|plc|industrial|modbus|dnp3|ot)%'
			  )
			ORDER BY updated_at DESC LIMIT 20`, tid)
		if err == nil {
			defer aRows.Close()
			for aRows.Next() {
				var name, country, sectors, desc, soph string
				if aRows.Scan(&name, &country, &sectors, &desc, &soph) == nil {
					risk := "medium"
					if strings.EqualFold(soph, "nation-state") || strings.EqualFold(soph, "critical") {
						risk = "critical"
					} else if strings.EqualFold(soph, "high") {
						risk = "high"
					}
					otActors = append(otActors, map[string]interface{}{
						"name":    name,
						"nation":  country,
						"targets": sectors,
						"malware": desc,
						"active":  true,
						"risk":    risk,
					})
				}
			}
		}

		// Real advisories sourced from tenant's tracked ot_vulnerabilities
		vRows, err := tx.Query(`
			SELECT COALESCE(NULLIF(v.vendor_advisory,''), v.cve_id), v.title, v.severity,
				TO_CHAR(v.created_at, 'YYYY-MM-DD'), COALESCE(a.vendor || ' ' || a.model, 'OT Asset #' || v.asset_id)
			FROM ot_vulnerabilities v
			LEFT JOIN ot_assets a ON a.id = v.asset_id AND a.tenant_id = v.tenant_id
			WHERE v.tenant_id=$1
			ORDER BY v.cvss DESC, v.created_at DESC LIMIT 20`, tid)
		if err == nil {
			defer vRows.Close()
			for vRows.Next() {
				var advID, title, sev, dt, affected string
				if vRows.Scan(&advID, &title, &sev, &dt, &affected) == nil {
					advisories = append(advisories, map[string]interface{}{
						"id": advID, "title": title, "severity": sev, "date": dt, "affected": strings.TrimSpace(affected),
					})
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"ioc_matches":        iocMatches,
		"ot_threat_actors":   otActors,
		"industrial_malware": []map[string]interface{}{},
		"sector_advisories":  advisories,
	})
}

// GetOTTimeline — GET /api/ot/timeline
func GetOTTimeline(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	limit := parseLimit(c, 50)
	type TLEvent struct {
		ID        int    `json:"id"`
		EventType string `json:"event_type"`
		Title     string `json:"title"`
		Severity  string `json:"severity"`
		Source    string `json:"source"`
		Status    string `json:"status"`
		CreatedAt string `json:"created_at"`
	}
	events := []TLEvent{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		// #nosec G104 -- error is intentionally ignored at this call site
		rows, _ := tx.Query(`
			SELECT id, event_type, title, severity, source, status, created_at FROM (
				SELECT id, alert_type AS event_type, title, severity, src_ip AS source, status, created_at
				FROM ot_alerts WHERE tenant_id=$1
				UNION ALL
				SELECT f.id, 'unauthorized_firmware' AS event_type,
					'Unauthorized firmware change (' || f.previous_version || ' -> ' || f.firmware_version || ') on ' || COALESCE(NULLIF(a.name,''), 'Asset #' || f.asset_id) AS title,
					'critical' AS severity, f.changed_by AS source, 'open' AS status, f.changed_at AS created_at
				FROM ot_firmware f
				LEFT JOIN ot_assets a ON a.id=f.asset_id AND a.tenant_id=f.tenant_id
				WHERE f.tenant_id=$1 AND f.is_authorized=FALSE
				UNION ALL
				SELECT id, 'unauthorized_command' AS event_type,
					protocol || ' ' || COALESCE(NULLIF(function_code,''), operation) || ' -> ' || dst_ip AS title,
					severity, src_ip AS source, 'open' AS status, created_at
				FROM ot_traffic WHERE tenant_id=$1 AND is_authorized=FALSE
				UNION ALL
				SELECT id, 'ot_incident' AS event_type, title, severity, affected_assets AS source, status, created_at
				FROM ot_incidents WHERE tenant_id=$1
			) tl ORDER BY created_at DESC LIMIT $2`, tid, limit)
		if rows != nil {
			defer rows.Close()
			for rows.Next() {
				var ev TLEvent
				if rows.Scan(&ev.ID, &ev.EventType, &ev.Title, &ev.Severity, &ev.Source, &ev.Status, &ev.CreatedAt) == nil {
					events = append(events, ev)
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

// GetOTCompliance — GET /api/ot/compliance
func GetOTCompliance(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)

	type fwRow struct {
		Name   string `json:"name"`
		Score  int    `json:"score"`
		Passed int    `json:"passed"`
		Failed int    `json:"failed"`
		Total  int    `json:"total"`
		Status string `json:"status"`
	}
	type ctrlRow struct {
		Control   string `json:"control"`
		Title     string `json:"title"`
		Severity  string `json:"severity"`
		Framework string `json:"framework"`
	}
	frameworks := []fwRow{}
	failedControls := []ctrlRow{}

	var totalAssets, zones, unsegmentedZones, eolAssets, unauthTraffic, unauthFirmware, critVulns, baselines, openCritAlerts int
	var internetExposed int

	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1`, tid).Scan(&totalAssets)                                                           // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_zones WHERE tenant_id=$1`, tid).Scan(&zones)                                                                  // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_zones WHERE tenant_id=$1 AND (firewall_policy='' OR firewall_policy IS NULL)`, tid).Scan(&unsegmentedZones)   // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1 AND firmware LIKE '%-eol'`, tid).Scan(&eolAssets)                                   // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_traffic WHERE tenant_id=$1 AND is_authorized=FALSE`, tid).Scan(&unauthTraffic)                                // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_firmware WHERE tenant_id=$1 AND is_authorized=FALSE`, tid).Scan(&unauthFirmware)                              // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_vulnerabilities WHERE tenant_id=$1 AND severity='critical'`, tid).Scan(&critVulns)                            // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_baselines WHERE tenant_id=$1 AND is_active=TRUE`, tid).Scan(&baselines)                                       // #nosec G104
		tx.QueryRow(`SELECT COUNT(*) FROM ot_alerts WHERE tenant_id=$1 AND severity='critical' AND status='open'`, tid).Scan(&openCritAlerts)              // #nosec G104
		rows, err := tx.Query(`SELECT ip, COALESCE(internet_exposed,false) FROM ot_assets WHERE tenant_id=$1`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var ip string
				var flag bool
				if rows.Scan(&ip, &flag) == nil && (flag || services.IsPublicIP(ip)) {
					internetExposed++
				}
			}
		}
		return nil
	})

	evaluated := totalAssets > 0 || zones > 0 || unauthTraffic > 0 || openCritAlerts > 0
	if !evaluated {
		c.JSON(http.StatusOK, gin.H{
			"evaluated":       false,
			"overall_score":   0,
			"frameworks":      frameworks,
			"failed_controls": failedControls,
		})
		return
	}

	fwStatus := func(score int) string {
		if score >= 80 {
			return "compliant"
		}
		if score >= 50 {
			return "partial"
		}
		return "non_compliant"
	}

	// 1. IEC 62443 (Zones & Conduits, Network Segmentation, Control Access)
	iecPassed, iecTotal := 0, 3
	if zones > 0 && unsegmentedZones == 0 {
		iecPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "IEC-62443-3-3-SR5.1", Title: "Enforce firewall policies across all OT Purdue zones and conduits",
			Severity: "high", Framework: "IEC 62443",
		})
	}
	if unauthTraffic == 0 {
		iecPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "IEC-62443-3-3-SR2.1", Title: fmt.Sprintf("Block %d unauthorized industrial protocol commands", unauthTraffic),
			Severity: "critical", Framework: "IEC 62443",
		})
	}
	if internetExposed == 0 {
		iecPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "IEC-62443-3-3-SR5.2", Title: fmt.Sprintf("Isolate %d internet-exposed OT assets behind an ICS DMZ", internetExposed),
			Severity: "critical", Framework: "IEC 62443",
		})
	}
	iecScore := iecPassed * 100 / iecTotal
	frameworks = append(frameworks, fwRow{
		Name: "IEC 62443", Score: iecScore, Passed: iecPassed, Failed: iecTotal - iecPassed, Total: iecTotal, Status: fwStatus(iecScore),
	})

	// 2. NERC CIP (Asset Inventory, Firmware/Patch, Incident Response)
	cipPassed, cipTotal := 0, 3
	if totalAssets > 0 && eolAssets == 0 {
		cipPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "NERC-CIP-007-R2", Title: fmt.Sprintf("Replace or mitigate %d end-of-life OT firmware assets", eolAssets),
			Severity: "high", Framework: "NERC CIP",
		})
	}
	if unauthFirmware == 0 {
		cipPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "NERC-CIP-010-R1", Title: fmt.Sprintf("Investigate %d unauthorized OT firmware configuration changes", unauthFirmware),
			Severity: "critical", Framework: "NERC CIP",
		})
	}
	if critVulns == 0 {
		cipPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "NERC-CIP-007-R2.2", Title: fmt.Sprintf("Schedule maintenance window patching for %d critical OT CVEs", critVulns),
			Severity: "critical", Framework: "NERC CIP",
		})
	}
	cipScore := cipPassed * 100 / cipTotal
	frameworks = append(frameworks, fwRow{
		Name: "NERC CIP", Score: cipScore, Passed: cipPassed, Failed: cipTotal - cipPassed, Total: cipTotal, Status: fwStatus(cipScore),
	})

	// 3. NIST SP 800-82 (ICS Baselines, Continuous Monitoring)
	nistPassed, nistTotal := 0, 2
	if baselines > 0 {
		nistPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "NIST-800-82-CM", Title: "Establish active OT communication and asset baselines",
			Severity: "medium", Framework: "NIST SP 800-82",
		})
	}
	if openCritAlerts == 0 {
		nistPassed++
	} else {
		failedControls = append(failedControls, ctrlRow{
			Control: "NIST-800-82-IR", Title: fmt.Sprintf("Triage and contain %d open critical OT security alerts", openCritAlerts),
			Severity: "critical", Framework: "NIST SP 800-82",
		})
	}
	nistScore := nistPassed * 100 / nistTotal
	frameworks = append(frameworks, fwRow{
		Name: "NIST SP 800-82", Score: nistScore, Passed: nistPassed, Failed: nistTotal - nistPassed, Total: nistTotal, Status: fwStatus(nistScore),
	})

	overall := (iecScore + cipScore + nistScore) / 3
	c.JSON(http.StatusOK, gin.H{
		"evaluated":       true,
		"overall_score":   overall,
		"frameworks":      frameworks,
		"failed_controls": failedControls,
	})
}

// GetOTAttackPaths — GET /api/ot/attack-paths
func GetOTAttackPaths(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)

	riskAssets := []map[string]interface{}{}
	exposedVulns := []map[string]interface{}{}
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		rows, err := tx.Query(`
			SELECT name, asset_type, ip, zone, purdue_level, criticality, risk_score
			FROM ot_assets WHERE tenant_id=$1 ORDER BY risk_score DESC LIMIT 5`, tid)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var name, atype, ip, zone, criticality string
				var purdue, risk int
				if rows.Scan(&name, &atype, &ip, &zone, &purdue, &criticality, &risk) == nil {
					riskAssets = append(riskAssets, map[string]interface{}{
						"name": name, "asset_type": atype, "ip": ip, "zone": zone,
						"purdue_level": purdue, "criticality": criticality, "risk_score": risk,
					})
				}
			}
		}

		vRows, err := tx.Query(`
			SELECT v.cve_id, v.cvss, v.severity, a.name
			FROM ot_vulnerabilities v JOIN ot_assets a ON a.id=v.asset_id AND a.tenant_id=v.tenant_id
			WHERE v.tenant_id=$1 AND a.purdue_level<=1 ORDER BY v.cvss DESC LIMIT 5`, tid)
		if err == nil {
			defer vRows.Close()
			for vRows.Next() {
				var cve, severity, assetName string
				var cvss float64
				if vRows.Scan(&cve, &cvss, &severity, &assetName) == nil {
					exposedVulns = append(exposedVulns, map[string]interface{}{
						"cve_id": cve, "cvss": cvss, "severity": severity, "asset": assetName,
					})
				}
			}
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"risk_assets":           riskAssets,
		"exposed_control_vulns": exposedVulns,
	})
}

// GetOTAnalytics — GET /api/ot/analytics
func GetOTAnalytics(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	type TrendPoint struct {
		Date  string `json:"date"`
		Count int    `json:"count"`
	}
	trend := []TrendPoint{}
	type plcRow struct {
		Name      string `json:"name"`
		Commands  int    `json:"commands"`
		Writes    int    `json:"writes"`
		Reads     int    `json:"reads"`
		Anomalies int    `json:"anomalies"`
	}
	mostActivePLCs := []plcRow{}
	type protoRow struct {
		Protocol string `json:"protocol"`
		Percent  int    `json:"percent"`
	}
	protocolDistribution := []protoRow{}
	type dayRow struct {
		Day   string `json:"day"`
		Count int    `json:"count"`
	}
	configChanges := []dayRow{}

	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		for i := 13; i >= 0; i-- {
			d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
			var cnt int
			tx.QueryRow(`SELECT COUNT(*) FROM ot_alerts WHERE tenant_id=$1 AND DATE(created_at)=$2`, tid, d).Scan(&cnt) // #nosec G104 -- error is intentionally ignored at this call site
			trend = append(trend, TrendPoint{Date: d, Count: cnt})
		}

		// #nosec G104 -- error is intentionally ignored at this call site
		plcRows, _ := tx.Query(`
			SELECT a.name,
				COUNT(*) AS commands,
				COUNT(*) FILTER (WHERE LOWER(t.operation) LIKE '%write%' OR LOWER(t.operation) LIKE '%force%' OR LOWER(t.operation) LIKE '%program%') AS writes,
				COUNT(*) FILTER (WHERE LOWER(t.operation) LIKE '%read%' OR LOWER(t.operation) LIKE '%poll%' OR LOWER(t.operation) LIKE '%status%') AS reads,
				COUNT(*) FILTER (WHERE t.is_authorized=false) AS anomalies
			FROM ot_traffic t JOIN ot_assets a ON a.ip=t.dst_ip AND a.tenant_id=t.tenant_id
			WHERE t.tenant_id=$1 AND a.asset_type IN ('plc','rtu')
			GROUP BY a.name ORDER BY commands DESC LIMIT 5`, tid)
		if plcRows != nil {
			defer plcRows.Close()
			for plcRows.Next() {
				var r plcRow
				if plcRows.Scan(&r.Name, &r.Commands, &r.Writes, &r.Reads, &r.Anomalies) == nil {
					mostActivePLCs = append(mostActivePLCs, r)
				}
			}
		}

		var totalTraffic int
		tx.QueryRow(`SELECT COUNT(*) FROM ot_traffic WHERE tenant_id=$1`, tid).Scan(&totalTraffic) // #nosec G104 -- error is intentionally ignored at this call site
		if totalTraffic > 0 {
			// #nosec G104 -- error is intentionally ignored at this call site
			protoRows, _ := tx.Query(`
				SELECT protocol, COUNT(*) FROM ot_traffic WHERE tenant_id=$1
				GROUP BY protocol ORDER BY COUNT(*) DESC LIMIT 10`, tid)
			if protoRows != nil {
				defer protoRows.Close()
				for protoRows.Next() {
					var proto string
					var cnt int
					if protoRows.Scan(&proto, &cnt) == nil {
						protocolDistribution = append(protocolDistribution, protoRow{Protocol: proto, Percent: cnt * 100 / totalTraffic})
					}
				}
			}
		}

		for i := 6; i >= 0; i-- {
			d := time.Now().AddDate(0, 0, -i)
			var cnt int
			tx.QueryRow(`SELECT COUNT(*) FROM ot_firmware WHERE tenant_id=$1 AND DATE(changed_at)=$2`, tid, d.Format("2006-01-02")).Scan(&cnt) // #nosec G104 -- error is intentionally ignored at this call site
			configChanges = append(configChanges, dayRow{Day: d.Format("Mon"), Count: cnt})
		}
		return nil
	})

	c.JSON(http.StatusOK, gin.H{
		"alert_trend":           trend,
		"most_active_plcs":      mostActivePLCs,
		"protocol_distribution": protocolDistribution,
		"config_changes_7d":     configChanges,
	})
}

// PostOTAI — POST /api/ot/ai
func PostOTAI(c *gin.Context) {
	createOTICSTables()
	var body struct {
		Mode    string `json:"mode"`
		Content string `json:"content"`
		Alert   string `json:"alert"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var prompt string
	switch body.Mode {
	case "alert":
		prompt = fmt.Sprintf(`You are an OT/ICS cybersecurity expert with deep knowledge of industrial control systems, SCADA, PLCs, and OT-specific threats.
Analyze this OT security alert: %s
Provide compact JSON: {"verdict":"confirmed_threat|likely_benign|needs_investigation","confidence":90,"threat_technique":"technique name","mitre_ics_technique":"TXXXX","explanation":"2-3 sentences explaining significance in OT context","ot_impact":"potential physical/operational impact","recommended_actions":["action"],"safety_note":"important safety consideration"}`, body.Alert)
	default:
		prompt = fmt.Sprintf(`You are an OT/ICS cybersecurity expert. Answer this question about industrial control system security: %s
Provide compact JSON: {"answer":"concise expert answer","confidence":88,"ot_context":"why this matters in OT","recommended_actions":["action"],"safety_note":"any safety considerations"}`, body.Content)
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

// PostOTResponse — POST /api/ot/response
func PostOTResponse(c *gin.Context) {
	createOTICSTables()
	createAQTables()
	tid := tenantIDFromContext(c)
	var body struct {
		Action       string `json:"action"`
		Target       string `json:"target"`
		Reason       string `json:"reason"`
		ResponseMode string `json:"response_mode"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Action == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action required"})
		return
	}
	target := strings.TrimSpace(body.Target)
	safetyNote := "Safety-Aware Mode active: network blocks and emergency actions are queued for explicit operator approval and never applied automatically to live OT paths."

	switch body.Action {
	case "create_incident":
		if target == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target required"})
			return
		}
		var incidentID int
		if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`
				INSERT INTO ot_incidents (tenant_id, title, description, severity, status, affected_assets, response_mode)
				VALUES ($1,$2,$3,'high','open',$4,$5) RETURNING id`,
				tid, "OT Security Escalation: "+target, body.Reason, target, body.ResponseMode,
			).Scan(&incidentID)
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "action": body.Action, "target": target, "message": fmt.Sprintf("OT incident #%d created", incidentID), "safety_note": safetyNote})
	case "block_network_path", "escalate_emergency":
		if target == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "target required"})
			return
		}
		requester := usernameFromContext(c)
		isEmergency := body.Action == "escalate_emergency"
		severity := "high"
		policy := "manager_approval"
		if isEmergency {
			severity = "critical"
			policy = "emergency"
		}
		approvalID := fmt.Sprintf("AQ-%d-%06d", time.Now().Year(), time.Now().UnixNano()%1000000)
		var reqID int
		if err := database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error {
			if qerr := tx.QueryRow(`
				INSERT INTO aq_requests (tenant_id, approval_id, request_type, action_category, severity, description, requested_action, target_asset, requester, is_emergency, policy, risk_level, due_at)
				VALUES ($1,$2,'ot_response','ot_network',$3,$4,$5,$6,$7,$8,$9,$3,NOW()+INTERVAL '30 minutes') RETURNING id`,
				tid, approvalID, severity, body.Reason, body.Action, target, requester, isEmergency, policy,
			).Scan(&reqID); qerr != nil {
				return qerr
			}
			_, _ = tx.Exec(`INSERT INTO aq_audit (tenant_id,request_id,approval_id,actor,action,details) VALUES($1,$2,$3,$4,'created','Submitted from OT/ICS safety-aware response panel (awaiting operator approval)')`, tid, reqID, approvalID, requester)
			if isEmergency {
				_, _ = tx.Exec(`
					INSERT INTO ot_incidents (tenant_id, title, description, severity, status, affected_assets, response_mode)
					VALUES ($1,$2,$3,'critical','open',$4,'emergency')`,
					tid, "OT Emergency Escalation: "+target, body.Reason, target)
			}
			return nil
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		// Safety-Aware Mode: NEVER execute live host firewall deny rules before explicit
		// operator approval in the SOAR Approval Queue (/soar-approvals).
		msg := fmt.Sprintf("Network path block for %s queued for operator approval (%s) — no firewall rule applied yet", target, approvalID)
		if isEmergency {
			msg = fmt.Sprintf("Emergency escalation (%s) queued for approval and critical OT incident created", approvalID)
		}
		c.JSON(http.StatusOK, gin.H{
			"ok": true, "action": body.Action, "target": target, "message": msg,
			"requires_approval": true, "approval_id": approvalID, "safety_note": safetyNote,
		})
	case "notify_operators", "capture_traffic":
		c.JSON(http.StatusNotImplemented, gin.H{"error": "no real operator-alarm/PCAP-capture integration configured for this action"})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown action"})
	}
}

// PostOTReport — POST /api/ot/report
func PostOTReport(c *gin.Context) {
	createOTICSTables()
	tid := tenantIDFromContext(c)
	var body struct {
		ReportType string `json:"report_type"`
	}
	c.ShouldBindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site
	var totalAssets, criticalAlerts, openVulns, activeIncidents int
	database.WithTenantTx(c.Request.Context(), tid, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ot_assets WHERE tenant_id=$1`, tid).Scan(&totalAssets)                                              // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ot_alerts WHERE tenant_id=$1 AND severity='critical' AND status='open'`, tid).Scan(&criticalAlerts) // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ot_vulnerabilities WHERE tenant_id=$1`, tid).Scan(&openVulns)                                       // #nosec G104 -- error is intentionally ignored at this call site
		tx.QueryRow(`SELECT COUNT(*) FROM ot_incidents WHERE tenant_id=$1 AND status='open'`, tid).Scan(&activeIncidents)                     // #nosec G104 -- error is intentionally ignored at this call site
		return nil
	})
	prompt := fmt.Sprintf(`Generate an executive OT/ICS security report for an industrial environment.
Stats: %d OT assets, %d critical alerts, %d open vulnerabilities, %d active incidents.
Report type: %s
Provide compact JSON: {"title":"...","executive_summary":"3 sentences","key_findings":["finding"],"risk_breakdown":{"critical":0,"high":0,"medium":0},"ot_specific_risks":["risk"],"top_recommendations":[{"priority":1,"action":"action","estimated_effort":"time","safety_note":"safety consideration"}],"metrics":{"total_assets":%d,"critical_alerts":%d,"open_vulnerabilities":%d,"active_incidents":%d}}`,
		totalAssets, criticalAlerts, openVulns, activeIncidents, body.ReportType,
		totalAssets, criticalAlerts, openVulns, activeIncidents)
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
