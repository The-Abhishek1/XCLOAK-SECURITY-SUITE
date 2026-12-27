package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xcloak-platform/database"
	"xcloak-platform/services"
)

// ── helpers ───────────────────────────────────────────────────────────────────

func mdmeNullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func mdmeID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()+int64(cryptoRandIntn(9999)))
}

func mdmeAudit(ctx context.Context, tid int, action, objType, objID, objName, actor, details string) {
	if database.DB == nil {
		return
	}
	err := database.WithTenantTx(ctx, tid, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO mdme_audit (tenant_id,action,object_type,object_id,object_name,actor,details)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			tid, action, objType, mdmeNullStr(objID), mdmeNullStr(objName), actor, details)
		return err
	})
	if err != nil {
		slog.Error("extended MDM audit write failed", "action", action, "error", err)
	}
}

func readMDMETenantJSON(ctx context.Context, tenantID int, query string, args ...any) (json.RawMessage, error) {
	var result json.RawMessage
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, query, args...).Scan(&result)
	})
	return result, err
}

func mdmeNotify(tid int, evtType, title, message, severity, deviceID string) {
	db := database.DB
	if db == nil {
		return
	}
	// #nosec G104 -- error is intentionally ignored at this call site
	db.Exec(`INSERT INTO mdme_notifications (tenant_id,event_type,title,message,severity,device_id)
		VALUES ($1,$2,$3,$4,$5,$6)`,
		tid, evtType, title, message, severity, mdmeNullStr(deviceID))
}

// ── table init ────────────────────────────────────────────────────────────────

func InitMDMETables() {
	db := database.DB
	if db == nil {
		return
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS mdme_devices (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			device_name TEXT NOT NULL,
			device_type TEXT NOT NULL DEFAULT 'smartphone',
			platform TEXT NOT NULL DEFAULT 'android',
			manufacturer TEXT,
			model TEXT,
			serial_number TEXT,
			imei TEXT,
			os_version TEXT,
			security_patch TEXT,
			owner TEXT,
			owner_email TEXT,
			department TEXT,
			business_unit TEXT,
			enrollment_status TEXT NOT NULL DEFAULT 'enrolled',
			compliance_status TEXT NOT NULL DEFAULT 'compliant',
			risk_score INTEGER DEFAULT 0,
			battery_level INTEGER DEFAULT 0,
			storage_total_gb FLOAT DEFAULT 0,
			storage_used_gb FLOAT DEFAULT 0,
			memory_total_gb FLOAT DEFAULT 0,
			memory_used_gb FLOAT DEFAULT 0,
			wifi_ssid TEXT,
			wifi_signal_pct INTEGER DEFAULT 0,
			cellular_carrier TEXT,
			cellular_signal_pct INTEGER DEFAULT 0,
			bluetooth_enabled BOOLEAN DEFAULT FALSE,
			gps_lat FLOAT DEFAULT 0,
			gps_lon FLOAT DEFAULT 0,
			gps_location TEXT,
			encryption_enabled BOOLEAN DEFAULT TRUE,
			rooted BOOLEAN DEFAULT FALSE,
			jailbroken BOOLEAN DEFAULT FALSE,
			screen_lock_enabled BOOLEAN DEFAULT TRUE,
			screen_lock_timeout_min INTEGER DEFAULT 5,
			biometric_enabled BOOLEAN DEFAULT FALSE,
			is_lost BOOLEAN DEFAULT FALSE,
			is_quarantined BOOLEAN DEFAULT FALSE,
			last_checkin_at TIMESTAMP,
			enrolled_at TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(tenant_id, device_id))`,

		`CREATE TABLE IF NOT EXISTS mdme_apps (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			app_id TEXT NOT NULL,
			app_name TEXT NOT NULL,
			bundle_id TEXT,
			version TEXT,
			vendor TEXT,
			category TEXT DEFAULT 'other',
			status TEXT DEFAULT 'approved',
			size_mb FLOAT DEFAULT 0,
			install_source TEXT DEFAULT 'user',
			managed BOOLEAN DEFAULT FALSE,
			last_used_at TIMESTAMP,
			installed_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS mdme_policies (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			policy_id TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL,
			policy_type TEXT NOT NULL DEFAULT 'security',
			platform TEXT NOT NULL DEFAULT 'all',
			enabled BOOLEAN DEFAULT TRUE,
			priority INTEGER DEFAULT 5,
			min_os_version TEXT,
			require_encryption BOOLEAN DEFAULT TRUE,
			require_screen_lock BOOLEAN DEFAULT TRUE,
			screen_lock_timeout INTEGER DEFAULT 5,
			require_biometric BOOLEAN DEFAULT FALSE,
			block_camera BOOLEAN DEFAULT FALSE,
			block_usb BOOLEAN DEFAULT FALSE,
			block_bluetooth BOOLEAN DEFAULT FALSE,
			require_vpn BOOLEAN DEFAULT FALSE,
			wifi_allowlist TEXT DEFAULT '[]',
			min_password_length INTEGER DEFAULT 8,
			require_complex_password BOOLEAN DEFAULT TRUE,
			max_failed_attempts INTEGER DEFAULT 10,
			devices_applied INTEGER DEFAULT 0,
			created_by TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS mdme_remote_actions (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			action_id TEXT NOT NULL UNIQUE,
			device_id TEXT NOT NULL,
			device_name TEXT,
			action_type TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending',
			initiated_by TEXT NOT NULL,
			completed_at TIMESTAMP,
			result TEXT,
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS mdme_timeline (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			device_id TEXT NOT NULL,
			event_type TEXT NOT NULL,
			summary TEXT NOT NULL,
			actor TEXT,
			severity TEXT DEFAULT 'info',
			details TEXT,
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS mdme_reports (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			report_id TEXT NOT NULL UNIQUE,
			title TEXT NOT NULL,
			report_type TEXT NOT NULL,
			generated_by TEXT NOT NULL,
			format TEXT DEFAULT 'pdf',
			size_bytes BIGINT DEFAULT 0,
			device_count INTEGER DEFAULT 0,
			created_at TIMESTAMP DEFAULT NOW())`,

		`CREATE TABLE IF NOT EXISTS mdme_notifications (
			id SERIAL PRIMARY KEY,
			tenant_id TEXT NOT NULL,
			event_type TEXT NOT NULL,
			title TEXT NOT NULL,
			message TEXT NOT NULL,
			severity TEXT NOT NULL DEFAULT 'info',
			device_id TEXT,
			read BOOLEAN DEFAULT FALSE,
			created_at TIMESTAMP DEFAULT NOW())`,
	}
	for _, s := range stmts {
		db.Exec(s) // #nosec G104 -- error is intentionally ignored at this call site
	}
	db.Exec(`ALTER TABLE mdme_reports ADD COLUMN IF NOT EXISTS summary TEXT`) // #nosec G104 -- error is intentionally ignored at this call site
}

// ── Dashboard ─────────────────────────────────────────────────────────────────

// syncEnrolledMDMDevicesToExtended mirrors live enrolled devices from mdm_devices
// (with dynamically evaluated compliance status) into mdme_devices so the /mdm
// Fleet Dashboard, Devices, Compliance, and Analytics views reflect real enrolled phones.
func syncEnrolledMDMDevicesToExtended(ctx context.Context, tenantID int) {
	if database.DB == nil {
		return
	}
	tidStr := fmt.Sprint(tenantID)
	// Preserve externally managed / explicitly recorded mdme_devices inventories
	// when present so read-only /api/mdme/* snapshots never mix synthetic mirrors
	// into pre-populated extended MDM datasets.
	var customCount int
	if err := database.DB.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM mdme_devices
		WHERE tenant_id=$1 AND device_id NOT LIKE 'android:%' AND device_id NOT LIKE 'ios:%'
	`, tidStr).Scan(&customCount); err != nil || customCount > 0 {
		return
	}
	devices, err := services.ListDevices(ctx, tenantID, "", "", "")
	if err != nil || len(devices) == 0 {
		return
	}
	for _, d := range devices {
		platform := strings.ToLower(strings.TrimSpace(d.Platform))
		if platform == "" {
			platform = "android"
		}
		devKey := fmt.Sprintf("%s:%d", platform, d.ID)
		enrollStatus := d.Status
		if enrollStatus == "" {
			enrollStatus = "enrolled"
		}
		compStatus := d.ComplianceStatus
		if compStatus == "" {
			compStatus = "unknown"
		}
		encrypted := d.IsEncrypted != nil && *d.IsEncrypted
		passcode := d.HasPasscode != nil && *d.HasPasscode
		rooted := d.IsJailbroken != nil && *d.IsJailbroken
		biometric := d.BiometricEnrolled != nil && *d.BiometricEnrolled
		battery := 0
		if d.BatteryLevel != nil {
			battery = *d.BatteryLevel
		}
		storageTotal := 0.0
		if d.StorageTotalGB != nil {
			storageTotal = *d.StorageTotalGB
		}
		storageUsed := 0.0
		if d.StorageTotalGB != nil && d.StorageFreeGB != nil && *d.StorageTotalGB >= *d.StorageFreeGB {
			storageUsed = *d.StorageTotalGB - *d.StorageFreeGB
		}
		riskScore := 10
		if rooted {
			riskScore += 60
		}
		if !encrypted {
			riskScore += 30
		}
		if !passcode {
			riskScore += 20
		}
		if d.DeveloperModeOn != nil && *d.DeveloperModeOn {
			riskScore += 20
		}
		if riskScore > 100 {
			riskScore = 100
		}
		// #nosec G104 -- error is intentionally ignored at this call site
		_, _ = database.DB.ExecContext(ctx, `
			INSERT INTO mdme_devices (
				tenant_id, device_id, device_name, device_type, platform, manufacturer, model,
				serial_number, os_version, security_patch, owner, owner_email, department,
				enrollment_status, compliance_status, risk_score, battery_level,
				storage_total_gb, storage_used_gb, wifi_ssid,
				encryption_enabled, rooted, jailbroken, screen_lock_enabled, biometric_enabled,
				last_checkin_at, enrolled_at, updated_at
			) VALUES (
				$1, $2, $3, 'smartphone', $4, $5, $6,
				$7, $8, $9, $10, $11, $12,
				$13, $14, $15, $16,
				$17, $18, $19,
				$20, $21, $22, $23, $24,
				$25, $26, NOW()
			)
			ON CONFLICT (tenant_id, device_id) DO UPDATE SET
				device_name         = EXCLUDED.device_name,
				manufacturer        = COALESCE(NULLIF(EXCLUDED.manufacturer, ''), mdme_devices.manufacturer),
				model               = COALESCE(NULLIF(EXCLUDED.model, ''), mdme_devices.model),
				os_version          = COALESCE(NULLIF(EXCLUDED.os_version, ''), mdme_devices.os_version),
				security_patch      = COALESCE(NULLIF(EXCLUDED.security_patch, ''), mdme_devices.security_patch),
				enrollment_status   = EXCLUDED.enrollment_status,
				compliance_status   = EXCLUDED.compliance_status,
				risk_score          = EXCLUDED.risk_score,
				battery_level       = EXCLUDED.battery_level,
				storage_total_gb    = EXCLUDED.storage_total_gb,
				storage_used_gb     = EXCLUDED.storage_used_gb,
				wifi_ssid           = COALESCE(NULLIF(EXCLUDED.wifi_ssid, ''), mdme_devices.wifi_ssid),
				encryption_enabled  = EXCLUDED.encryption_enabled,
				rooted              = EXCLUDED.rooted,
				jailbroken          = EXCLUDED.jailbroken,
				screen_lock_enabled = EXCLUDED.screen_lock_enabled,
				biometric_enabled   = EXCLUDED.biometric_enabled,
				last_checkin_at     = EXCLUDED.last_checkin_at,
				updated_at          = NOW()
		`, tidStr, devKey, d.DeviceName, platform, d.Manufacturer, d.Model,
			d.SerialNumber, d.OSVersion, d.SecurityPatchLevel, d.OwnerEmail, d.OwnerEmail, "",
			enrollStatus, compStatus, riskScore, battery,
			storageTotal, storageUsed, d.WifiSSID,
			encrypted, rooted && platform == "android", rooted && platform == "ios", passcode, biometric,
			d.LastCheckIn, d.EnrolledAt)
	}
}

func GetMDMEDashboard(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	tenantID := tenantIDFromContext(c)
	syncEnrolledMDMDevicesToExtended(c.Request.Context(), tenantID)
	result, err := readMDMETenantJSON(c.Request.Context(), tenantID, `
		WITH devices AS (
			SELECT device_id, device_name, platform, enrollment_status, compliance_status,
				rooted, jailbroken, is_lost, is_quarantined, risk_score, last_checkin_at
			FROM mdme_devices WHERE tenant_id=$1
		), totals AS (
			SELECT count(*) AS total,
				count(*) FILTER (WHERE enrollment_status='enrolled') AS enrolled,
				count(*) FILTER (WHERE enrollment_status='unenrolled') AS unmanaged,
				count(*) FILTER (WHERE compliance_status='compliant') AS compliant,
				count(*) FILTER (WHERE compliance_status='non_compliant') AS non_compliant,
				count(*) FILTER (WHERE rooted OR jailbroken) AS rooted_jailbroken,
				count(*) FILTER (WHERE is_lost) AS lost,
				count(*) FILTER (WHERE is_quarantined) AS quarantined,
				count(*) FILTER (WHERE (rooted OR jailbroken) IS NULL OR is_lost IS NULL) AS unknown_health,
				avg(risk_score) AS avg_risk_score,
				count(risk_score) AS risk_observations
			FROM devices
		)
		SELECT row_to_json(summary) FROM (
			SELECT total, enrolled, unmanaged, compliant, non_compliant,
				total-compliant-non_compliant AS unknown_compliance,
				rooted_jailbroken, lost, quarantined, avg_risk_score, risk_observations,
				enrolled * 100 / NULLIF(total, 0) AS enrollment_rate,
				compliant * 100 / NULLIF(total, 0) AS compliance_rate,
				CASE WHEN unknown_health=0 AND compliant+non_compliant=total
					THEN (compliant*100/NULLIF(total, 0) + (total-rooted_jailbroken)*100/NULLIF(total, 0) +
						(total-lost)*100/NULLIF(total, 0))/3 END AS health_score,
				(SELECT count(*) FROM mdme_threats WHERE tenant_id=$1 AND status='open') AS open_threats,
				ARRAY(
					SELECT row_to_json(platforms) FROM (
						SELECT platform, count(*) AS count FROM devices
						GROUP BY platform ORDER BY count DESC, platform
					) platforms
				) AS by_platform,
				ARRAY(
					SELECT row_to_json(checkins) FROM (
						SELECT device_id, device_name, platform, compliance_status, risk_score,
							last_checkin_at AT TIME ZONE 'UTC' AS last_checkin_at
						FROM devices WHERE last_checkin_at IS NOT NULL
						ORDER BY last_checkin_at DESC, device_id LIMIT 8
					) checkins
				) AS recent_checkins
			FROM totals
		) summary`, fmt.Sprint(tenantID))
	if err != nil {
		writeMDMEFleetReadError(c, "dashboard", err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func writeMDMEFleetReadError(c *gin.Context, operation string, err error) {
	slog.Error("extended MDM fleet read failed", "operation", operation, "error", err)
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to load the extended MDM " + operation})
}

// ── Device Inventory ──────────────────────────────────────────────────────────

const mdmeDeviceListColumns = `device_id, device_name, device_type, platform, manufacturer, model,
	serial_number, imei, os_version, owner, owner_email, department, business_unit,
	enrollment_status, compliance_status, risk_score, battery_level, rooted, jailbroken,
	is_lost, is_quarantined, encryption_enabled, screen_lock_enabled,
	last_checkin_at AT TIME ZONE 'UTC' AS last_checkin_at,
	enrolled_at AT TIME ZONE 'UTC' AS enrolled_at`

func mdmeInventoryError(c *gin.Context, operation string, err error) {
	slog.Error("extended MDM inventory read failed", "operation", operation, "error", err)
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to load extended device inventory"})
}

func GetMDMEDevices(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	syncEnrolledMDMDevicesToExtended(c.Request.Context(), tid)
	tidStr := fmt.Sprintf("%d", tid)

	search := c.Query("search")
	platform := c.Query("platform")
	compliance := c.Query("compliance")
	enrollment := c.Query("enrollment")
	dept := c.Query("department")
	riskLevel := c.Query("risk_level")
	limit := parseLimit(c, 500)

	where := []string{"tenant_id=$1"}
	args := []interface{}{tidStr}
	i := 2

	if search != "" {
		where = append(where, fmt.Sprintf("(device_name ILIKE $%d OR owner ILIKE $%d OR imei ILIKE $%d OR serial_number ILIKE $%d)", i, i, i, i))
		args = append(args, "%"+search+"%")
		i++
	}
	if platform != "" {
		where = append(where, fmt.Sprintf("platform=$%d", i))
		args = append(args, platform)
		i++
	}
	if compliance != "" {
		where = append(where, fmt.Sprintf("compliance_status=$%d", i))
		args = append(args, compliance)
		i++
	}
	if enrollment != "" {
		where = append(where, fmt.Sprintf("enrollment_status=$%d", i))
		args = append(args, enrollment)
		i++
	}
	if dept != "" {
		where = append(where, fmt.Sprintf("department=$%d", i))
		args = append(args, dept)
		i++
	}
	if riskLevel == "high" {
		where = append(where, "risk_score >= 70")
	} else if riskLevel == "critical" {
		where = append(where, "risk_score >= 85")
	}

	args = append(args, limit)
	// #nosec G201 -- SQL text is built from internal identifiers or intervals; user values stay parameterized
	q := fmt.Sprintf(`SELECT row_to_json(device) FROM (
		SELECT %s FROM mdme_devices WHERE %s
		ORDER BY risk_score DESC NULLS LAST, last_checkin_at DESC NULLS LAST, device_id LIMIT $%d
	) device`, mdmeDeviceListColumns, strings.Join(where, " AND "), i)

	c.Header("Cache-Control", "private, no-store")
	rows, err := db.QueryContext(c.Request.Context(), q, args...)
	if err != nil {
		mdmeInventoryError(c, "list devices", err)
		return
	}
	defer rows.Close()

	devices := []json.RawMessage{}
	for rows.Next() {
		var device json.RawMessage
		if err := rows.Scan(&device); err != nil {
			mdmeInventoryError(c, "scan device", err)
			return
		}
		devices = append(devices, device)
	}
	if err := rows.Err(); err != nil {
		mdmeInventoryError(c, "read devices", err)
		return
	}
	c.JSON(http.StatusOK, devices)
}

// ── Device Detail ─────────────────────────────────────────────────────────────

func GetMDMEDeviceDetail(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	tid := tenantIDFromContext(c)
	devID := c.Param("id")

	var name string
	var detail json.RawMessage
	err := database.DB.QueryRowContext(c.Request.Context(), `
		SELECT device.device_name, row_to_json(device) FROM (
			SELECT `+mdmeDeviceListColumns+`, security_patch,
				storage_total_gb, storage_used_gb, memory_total_gb, memory_used_gb,
				CASE WHEN storage_total_gb > 0 THEN trunc(storage_used_gb / storage_total_gb * 100)::integer END AS storage_pct,
				CASE WHEN memory_total_gb > 0 THEN trunc(memory_used_gb / memory_total_gb * 100)::integer END AS memory_pct,
				wifi_ssid, wifi_signal_pct, cellular_carrier, cellular_signal_pct, bluetooth_enabled,
				gps_lat, gps_lon, gps_location, screen_lock_timeout_min, biometric_enabled,
				ARRAY(
					SELECT row_to_json(app) FROM (
						SELECT app_name, bundle_id, version, vendor, category, status, size_mb, managed,
							last_used_at AT TIME ZONE 'UTC' AS last_used_at
						FROM mdme_apps WHERE tenant_id = d.tenant_id AND device_id = d.device_id
						ORDER BY app_name, id LIMIT 50
					) app
				) AS installed_apps,
				ARRAY(
					SELECT row_to_json(event) FROM (
						SELECT event_type, summary, actor, severity, details, created_at AT TIME ZONE 'UTC' AS created_at
						FROM mdme_timeline WHERE tenant_id = d.tenant_id AND device_id = d.device_id
						ORDER BY created_at DESC NULLS LAST, id DESC LIMIT 20
					) event
				) AS timeline,
				ARRAY(
					SELECT row_to_json(action) FROM (
						SELECT action_type, status, initiated_by, result, created_at AT TIME ZONE 'UTC' AS created_at
						FROM mdme_remote_actions WHERE tenant_id = d.tenant_id AND device_id = d.device_id
						ORDER BY created_at DESC NULLS LAST, id DESC LIMIT 10
					) action
				) AS recent_actions
			FROM mdme_devices d WHERE d.tenant_id = $1 AND d.device_id = $2
		) device`, fmt.Sprint(tid), devID).Scan(&name, &detail)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "device not found"})
		return
	}
	if err != nil {
		mdmeInventoryError(c, "get device", err)
		return
	}

	mdmeAudit(c.Request.Context(), tid, "device_viewed", "device", devID, name, usernameFromContext(c), "")
	c.JSON(http.StatusOK, detail)
}

// ── Apps ──────────────────────────────────────────────────────────────────────

func GetMDMEApps(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	page, err := strconv.ParseInt(c.DefaultQuery("page", "1"), 10, 32)
	if err != nil || page < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "page must be a positive integer"})
		return
	}
	limit := parseLimit(c, 200)

	var result json.RawMessage
	err = database.DB.QueryRowContext(c.Request.Context(), `
		WITH inventory AS (
			SELECT id, device_id, app_name, bundle_id, version, vendor, category, status, size_mb, installed_at
			FROM mdme_apps
			WHERE tenant_id = $1
		), installations AS (
			SELECT DISTINCT ON (app_name, bundle_id, version, vendor, category, status, device_id)
				app_name, bundle_id, version, vendor, category, status, size_mb, installed_at
			FROM inventory
			WHERE ($2 = '' OR status = $2)
				AND ($3 = '' OR strpos(lower(app_name), lower($3)) > 0
					OR strpos(lower(COALESCE(bundle_id, '')), lower($3)) > 0)
			ORDER BY app_name, bundle_id, version, vendor, category, status, device_id,
				installed_at DESC NULLS LAST, id DESC
		), app_groups AS (
			SELECT app_name, bundle_id, version, vendor, category, status,
				count(*) AS device_count, sum(size_mb) AS total_size_mb,
				max(installed_at) AT TIME ZONE 'UTC' AS last_installed_at
			FROM installations
			GROUP BY app_name, bundle_id, version, vendor, category, status
		)
		SELECT json_build_object(
			'apps', ARRAY(
				SELECT row_to_json(app) FROM (
					SELECT *, last_installed_at AS last_seen
					FROM app_groups
					ORDER BY device_count DESC, app_name, bundle_id, version, vendor, category, status
					LIMIT $4 OFFSET $5
				) app
			),
			'total', (SELECT count(*) FROM app_groups),
			'summary', (
				SELECT json_build_object(
					'approved', count(DISTINCT NULLIF(btrim(bundle_id), '')) FILTER (WHERE status = 'approved'),
					'blocked', count(DISTINCT NULLIF(btrim(bundle_id), '')) FILTER (WHERE status = 'blocked'),
					'risky', count(DISTINCT NULLIF(btrim(bundle_id), '')) FILTER (WHERE status = 'risky')
				)
				FROM inventory
			)
		)`, fmt.Sprint(tenantIDFromContext(c)), c.Query("status"), strings.TrimSpace(c.Query("search")),
		limit, (page-1)*int64(limit)).Scan(&result)
	if err != nil {
		slog.Error("extended MDM application inventory read failed", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to load extended application inventory"})
		return
	}
	c.JSON(http.StatusOK, result)
}

// ── Policies ──────────────────────────────────────────────────────────────────

func GetMDMEPolicies(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	var policies json.RawMessage
	err := database.DB.QueryRowContext(c.Request.Context(), `
		SELECT to_json(ARRAY(
			SELECT row_to_json(policy) FROM (
				SELECT policy_id, name, policy_type, platform, enabled, priority, min_os_version,
					require_encryption, require_screen_lock, screen_lock_timeout, require_biometric,
					block_camera, block_usb, block_bluetooth, require_vpn, min_password_length,
					require_complex_password, max_failed_attempts, devices_applied, created_by,
					created_at AT TIME ZONE 'UTC' AS created_at
				FROM mdme_policies WHERE tenant_id=$1
				ORDER BY priority ASC NULLS LAST, name, policy_id
			) policy
		))`, fmt.Sprint(tenantIDFromContext(c))).Scan(&policies)
	if err != nil {
		writeMDMEComplianceError(c, "policies", err)
		return
	}
	c.JSON(http.StatusOK, policies)
}

type mdmeMinimumOS struct {
	version string
	invalid bool
}

func (m mdmeMinimumOS) withVersion(version string) mdmeMinimumOS {
	base := m.version
	if base == "" {
		base = "0"
	}
	order, valid := services.CompareMDMOSVersions(version, base)
	if !valid {
		m.invalid = true
	} else if m.version == "" || order > 0 {
		m.version = version
	}
	return m
}

type mdmeCoverage struct {
	Control       string `json:"control"`
	Passed        int    `json:"passed"`
	Failed        int    `json:"failed"`
	Unknown       int    `json:"unknown"`
	NotApplicable int    `json:"not_applicable"`
	Percent       int    `json:"pct"`
}

func (coverage *mdmeCoverage) observe(value *bool) {
	switch {
	case value == nil:
		coverage.Unknown++
	case *value:
		coverage.Passed++
	default:
		coverage.Failed++
	}
}

type mdmeComplianceDevice struct {
	ID        string     `json:"device_id"`
	Name      string     `json:"device_name"`
	Platform  string     `json:"platform"`
	Owner     *string    `json:"owner"`
	Dept      *string    `json:"department"`
	RiskScore *int       `json:"risk_score"`
	CheckIn   *time.Time `json:"last_checkin_at"`
}

func writeMDMEComplianceError(c *gin.Context, operation string, err error) {
	slog.Error("extended MDM compliance read failed", "operation", operation, "error", err)
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to load extended MDM " + operation})
}

func GetMDMECompliance(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	ctx := c.Request.Context()
	syncEnrolledMDMDevicesToExtended(ctx, tenantIDFromContext(c))
	tenantID := fmt.Sprint(tenantIDFromContext(c))
	tx, err := database.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		writeMDMEComplianceError(c, "compliance", err)
		return
	}
	defer tx.Rollback()

	minimums := map[string]mdmeMinimumOS{}
	policies, err := tx.QueryContext(ctx, `
		SELECT lower(trim(platform)), trim(min_os_version) FROM mdme_policies
		WHERE tenant_id=$1 AND enabled IS TRUE AND NULLIF(trim(min_os_version), '') IS NOT NULL`, tenantID)
	if err != nil {
		writeMDMEComplianceError(c, "compliance", err)
		return
	}
	for policies.Next() {
		var platform, minimum string
		if err := policies.Scan(&platform, &minimum); err != nil {
			policies.Close() // #nosec G104 -- error is intentionally ignored at this call site
			writeMDMEComplianceError(c, "compliance", err)
			return
		}
		minimums[platform] = minimums[platform].withVersion(minimum)
	}
	policies.Close() // #nosec G104 -- error is intentionally ignored at this call site
	if err := policies.Err(); err != nil {
		writeMDMEComplianceError(c, "compliance", err)
		return
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT d.device_id, d.device_name, d.platform, d.owner, d.department, d.risk_score,
			d.last_checkin_at AT TIME ZONE 'UTC', d.compliance_status, d.os_version,
			d.encryption_enabled, d.screen_lock_enabled, d.biometric_enabled,
			NOT (d.rooted OR d.jailbroken), blocked.device_id IS NOT NULL
		FROM mdme_devices d
		LEFT JOIN (
			SELECT DISTINCT device_id FROM mdme_apps WHERE tenant_id=$1 AND status='blocked'
		) blocked ON blocked.device_id=d.device_id
		WHERE d.tenant_id=$1
		ORDER BY d.risk_score DESC NULLS LAST, d.device_id`, tenantID)
	if err != nil {
		writeMDMEComplianceError(c, "compliance", err)
		return
	}
	defer rows.Close()

	enc := mdmeCoverage{Control: "Device Encryption"}
	screenLock := mdmeCoverage{Control: "Screen Lock Enabled"}
	bio := mdmeCoverage{Control: "Biometric Authentication"}
	notRooted := mdmeCoverage{Control: "Not Rooted/Jailbroken"}
	minimumOS := mdmeCoverage{Control: "Minimum OS Version"}
	var total, compliant, nonCompliant, blockedApps int
	devices := []mdmeComplianceDevice{}
	for rows.Next() {
		var device mdmeComplianceDevice
		var status, version *string
		var encrypted, locked, biometric, clean *bool
		var blocked bool
		if err := rows.Scan(&device.ID, &device.Name, &device.Platform, &device.Owner, &device.Dept,
			&device.RiskScore, &device.CheckIn, &status, &version, &encrypted, &locked, &biometric, &clean, &blocked); err != nil {
			writeMDMEComplianceError(c, "compliance", err)
			return
		}
		total++
		if status != nil {
			switch *status {
			case "compliant":
				compliant++
			case "non_compliant":
				nonCompliant++
				if len(devices) < 20 {
					devices = append(devices, device)
				}
			}
		}
		enc.observe(encrypted)
		screenLock.observe(locked)
		bio.observe(biometric)
		notRooted.observe(clean)
		if blocked {
			blockedApps++
		}

		platform := strings.ToLower(strings.TrimSpace(device.Platform))
		minimum := minimums["all"]
		if specific := minimums[platform]; specific.version != "" || specific.invalid {
			if specific.version != "" {
				minimum = minimum.withVersion(specific.version)
			}
			minimum.invalid = minimum.invalid || specific.invalid
		}
		if minimum.version == "" && !minimum.invalid {
			minimumOS.NotApplicable++
			continue
		}
		var observed string
		if version != nil {
			observed = strings.TrimSpace(*version)
			if platform == "android" {
				observed = strings.TrimPrefix(observed, "Android ")
			}
		}
		order, valid := services.CompareMDMOSVersions(observed, minimum.version)
		switch {
		case valid && order < 0:
			minimumOS.Failed++
		case !valid || minimum.invalid:
			minimumOS.Unknown++
		default:
			minimumOS.Passed++
		}
	}
	if err := rows.Err(); err != nil {
		writeMDMEComplianceError(c, "compliance", err)
		return
	}
	if err := tx.Commit(); err != nil {
		writeMDMEComplianceError(c, "compliance", err)
		return
	}

	controls := []mdmeCoverage{enc, screenLock, bio, notRooted, minimumOS}
	for i, coverage := range controls {
		if applicable := total - coverage.NotApplicable; applicable > 0 {
			controls[i].Percent = coverage.Passed * 100 / applicable
		}
	}
	violations := []gin.H{}
	for _, v := range []struct {
		label, severity string
		count           int
	}{
		{"Encryption disabled", "critical", enc.Failed},
		{"Screen lock not set", "high", screenLock.Failed},
		{"Rooted/Jailbroken", "critical", notRooted.Failed},
		{"OS below minimum version", "high", minimumOS.Failed},
		{"Blocked app installed", "medium", blockedApps},
	} {
		if v.count > 0 {
			violations = append(violations, gin.H{"violation": v.label, "count": v.count, "severity": v.severity})
		}
	}
	rate := 0
	if total > 0 {
		rate = compliant * 100 / total
	}
	c.JSON(http.StatusOK, gin.H{
		"total": total, "compliant": compliant, "non_compliant": nonCompliant,
		"unknown": total - compliant - nonCompliant, "compliance_rate": rate,
		"controls": controls, "non_compliant_devices": devices, "violations": violations,
	})
}

// ── Remote Actions ────────────────────────────────────────────────────────────

func PostMDMERemoteAction(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	c.JSON(http.StatusGone, gin.H{
		"error": "Extended MDM action history is read-only. Use MDM → Devices for enrolled Android actions.",
	})
}

func GetMDMERemoteActions(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	tenantID := fmt.Sprint(tenantIDFromContext(c))
	deviceID := c.Query("device_id")
	rows, err := database.DB.QueryContext(c.Request.Context(), `
		SELECT row_to_json(action) FROM (
			SELECT action_id, device_id, device_name, action_type, status, initiated_by, result,
				completed_at AT TIME ZONE 'UTC' AS completed_at, created_at AT TIME ZONE 'UTC' AS created_at
			FROM mdme_remote_actions
			WHERE tenant_id=$1 AND ($2='' OR device_id=$2)
			ORDER BY created_at DESC NULLS LAST, id DESC LIMIT $3
		) action`, tenantID, deviceID, parseLimit(c, 100))
	if err != nil {
		writeMDMEActionHistoryError(c, err)
		return
	}
	defer rows.Close()

	actions := []json.RawMessage{}
	for rows.Next() {
		var action json.RawMessage
		if err := rows.Scan(&action); err != nil {
			writeMDMEActionHistoryError(c, err)
			return
		}
		actions = append(actions, action)
	}
	if err := rows.Err(); err != nil {
		writeMDMEActionHistoryError(c, err)
		return
	}
	c.JSON(http.StatusOK, actions)
}

func writeMDMEActionHistoryError(c *gin.Context, err error) {
	slog.Error("extended MDM action history read failed", "error", err)
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to load extended MDM action history"})
}

// ── Threats ───────────────────────────────────────────────────────────────────

func GetMDMEThreats(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	tenantID := tenantIDFromContext(c)
	result, err := readMDMETenantJSON(c.Request.Context(), tenantID, `
		WITH findings AS (
			SELECT threat_id, device_id, device_name, threat_type, title, description, severity, status,
				detected_at AT TIME ZONE 'UTC' AS detected_at,
				CASE WHEN status='resolved' THEN resolved_at AT TIME ZONE 'UTC' END AS resolved_at,
				CASE WHEN status='resolved' THEN resolved_by END AS resolved_by
			FROM mdme_threats WHERE tenant_id=$1
		)
		SELECT json_build_object(
			'threats', ARRAY(
				SELECT row_to_json(finding) FROM findings finding
				ORDER BY CASE status WHEN 'open' THEN 1 WHEN 'investigating' THEN 2 ELSE 3 END,
					CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
					detected_at DESC NULLS LAST, threat_id
			),
			'summary', (
				SELECT json_build_object(
					'open', count(*) FILTER (WHERE status='open'),
					'investigating', count(*) FILTER (WHERE status='investigating'),
					'resolved', count(*) FILTER (WHERE status='resolved')
				) FROM findings
			)
		)`, fmt.Sprint(tenantID))
	if err != nil {
		slog.Error("extended MDM threat read failed", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to load extended MDM threats"})
		return
	}
	c.JSON(http.StatusOK, result)
}

var errMDMEThreatTransition = errors.New("threat status changed or the requested transition is unavailable")

func PatchMDMEThreat(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	var body struct {
		Status string `json:"status" binding:"required,oneof=investigating resolved"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be investigating or resolved"})
		return
	}

	ctx := c.Request.Context()
	tenantID := tenantIDFromContext(c)
	threatID := c.Param("id")
	actor := usernameFromContext(c)
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var current, title string
		err := tx.QueryRowContext(ctx, `
			SELECT status, title FROM mdme_threats WHERE tenant_id=$1 AND threat_id=$2 FOR NO KEY UPDATE
		`, fmt.Sprint(tenantID), threatID).Scan(&current, &title)
		if err != nil || current == body.Status {
			return err
		}
		if current == "resolved" || (body.Status == "investigating" && current != "open") {
			return errMDMEThreatTransition
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE mdme_threats
			SET status=$1, resolved_at=CASE WHEN $1='resolved' THEN NOW() END,
				resolved_by=CASE WHEN $1='resolved' THEN $2 END
			WHERE tenant_id=$3 AND threat_id=$4
		`, body.Status, actor, fmt.Sprint(tenantID), threatID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO mdme_audit (tenant_id,action,object_type,object_id,object_name,actor,details)
			VALUES ($1,'threat_updated','threat',$2,$3,$4,$5)
		`, fmt.Sprint(tenantID), threatID, title, actor, fmt.Sprintf("%s → %s", current, body.Status))
		return err
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.JSON(http.StatusNotFound, gin.H{"error": "threat not found"})
	case errors.Is(err, errMDMEThreatTransition):
		c.JSON(http.StatusConflict, gin.H{"error": errMDMEThreatTransition.Error()})
	case err != nil:
		slog.Error("extended MDM threat update failed", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to update extended MDM threat"})
	default:
		c.JSON(http.StatusOK, gin.H{"status": "updated", "threat_status": body.Status})
	}
}

// ── Timeline ──────────────────────────────────────────────────────────────────

func GetMDMETimeline(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	devID := c.Param("id")
	limit := parseLimit(c, 50)

	var events []map[string]interface{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT event_type,summary,actor,severity,details,created_at
		FROM mdme_timeline WHERE tenant_id=$1 AND device_id=$2
		ORDER BY created_at DESC LIMIT $3`, tidStr, devID, limit)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var etype, summ, actor, sev string
			var det, ca *string
			if e := rows.Scan(&etype, &summ, &actor, &sev, &det, &ca); e == nil {
				events = append(events, map[string]interface{}{
					"event_type": etype, "summary": summ, "actor": actor,
					"severity": sev, "details": det, "created_at": ca,
				})
			}
		}
	}
	if events == nil {
		events = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, events)
}

// ── Analytics ─────────────────────────────────────────────────────────────────

func GetMDMEAnalytics(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	var result json.RawMessage
	err := database.DB.QueryRowContext(c.Request.Context(), `
		WITH devices AS (
			SELECT device_id, platform, NULLIF(trim(os_version),'') AS os_version,
				device_type, NULLIF(trim(department),'') AS department, enrolled_at
			FROM mdme_devices WHERE tenant_id=$1
		), current_month AS (
			SELECT date_trunc('month', now() AT TIME ZONE 'UTC') AS month_start
		), months AS (
			SELECT generate_series(month_start - interval '5 months', month_start, interval '1 month') AS month_start
			FROM current_month
		), enrollments AS (
			SELECT date_trunc('month', enrolled_at) AS month_start, count(*) AS enrolled
			FROM devices
			WHERE enrolled_at >= (SELECT min(month_start) FROM months)
				AND enrolled_at <= now() AT TIME ZONE 'UTC'
			GROUP BY 1
		)
		SELECT json_build_object(
			'os_distribution', ARRAY(
				SELECT row_to_json(os) FROM (
					SELECT platform, os_version, count(*) AS count
					FROM devices GROUP BY platform, os_version ORDER BY platform, count DESC, os_version NULLS LAST
				) os
			),
			'type_distribution', ARRAY(
				SELECT row_to_json(types) FROM (
					SELECT device_type, count(*) AS count FROM devices GROUP BY device_type ORDER BY count DESC, device_type
				) types
			),
			'dept_distribution', ARRAY(
				SELECT row_to_json(departments) FROM (
					SELECT department, count(*) AS count FROM devices GROUP BY department ORDER BY count DESC, department NULLS LAST
				) departments
			),
			'enrollment_trend', ARRAY(
				SELECT row_to_json(months_row) FROM (
					SELECT to_char(m.month_start, 'Mon') AS month, m.month_start::date AS month_start,
						COALESCE(e.enrolled, 0) AS enrolled
					FROM months m LEFT JOIN enrollments e ON e.month_start=m.month_start
					ORDER BY m.month_start
				) months_row
			),
			'top_apps', ARRAY(
				SELECT row_to_json(apps) FROM (
					SELECT a.app_name, a.bundle_id, a.category, count(DISTINCT a.device_id) AS device_count
					FROM mdme_apps a JOIN devices d ON d.device_id=a.device_id
					WHERE a.tenant_id=$1
					GROUP BY a.app_name, a.bundle_id, a.category
					ORDER BY device_count DESC, a.app_name, a.bundle_id, a.category LIMIT 8
				) apps
			)
		)`, fmt.Sprint(tenantIDFromContext(c))).Scan(&result)
	if err != nil {
		writeMDMEFleetReadError(c, "analytics", err)
		return
	}
	c.JSON(http.StatusOK, result)
}

// ── AI ────────────────────────────────────────────────────────────────────────

func PostMDMEAI(c *gin.Context) {
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	var body struct {
		Action   string `json:"action"`
		DeviceID string `json:"device_id"`
	}
	c.BindJSON(&body) // #nosec G104 -- error is intentionally ignored at this call site

	db := database.DB
	var ctx strings.Builder

	var total, enrolled, compliant, nonCompliant, rooted, lost, quarantined int
	var encEnabled, screenLock, bio int
	db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1`, tidStr).Scan(&total) // #nosec G104 -- error is intentionally ignored at this call site
	if total > 0 {
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND enrollment_status='enrolled'`, tidStr).Scan(&enrolled)          // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND compliance_status='compliant'`, tidStr).Scan(&compliant)        // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND compliance_status='non_compliant'`, tidStr).Scan(&nonCompliant) // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND (rooted=TRUE OR jailbroken=TRUE)`, tidStr).Scan(&rooted)        // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND is_lost=TRUE`, tidStr).Scan(&lost)                              // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND is_quarantined=TRUE`, tidStr).Scan(&quarantined)                // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND encryption_enabled=TRUE`, tidStr).Scan(&encEnabled)             // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND screen_lock_enabled=TRUE`, tidStr).Scan(&screenLock)            // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND biometric_enabled=TRUE`, tidStr).Scan(&bio)                     // #nosec G104 -- error is intentionally ignored at this call site
	}
	var avgRisk float64
	db.QueryRow(`SELECT COALESCE(AVG(risk_score),0) FROM mdme_devices WHERE tenant_id=$1`, tidStr).Scan(&avgRisk) // #nosec G104 -- error is intentionally ignored at this call site

	// Also incorporate live enrolled mobile devices from mdm_devices so fresh self-hosted installs get real AI analysis
	var liveTotal, liveEnrolled, liveRooted, liveEnc, livePasscode, liveBio int
	// #nosec G104 -- error is intentionally ignored at this call site
	db.QueryRow(`SELECT COUNT(*),
		COUNT(*) FILTER (WHERE status='enrolled'),
		COUNT(*) FILTER (WHERE is_jailbroken=TRUE),
		COUNT(*) FILTER (WHERE is_encrypted=TRUE),
		COUNT(*) FILTER (WHERE has_passcode=TRUE),
		COUNT(*) FILTER (WHERE biometric_enrolled=TRUE)
		FROM mdm_devices WHERE tenant_id=$1`, tid).Scan(&liveTotal, &liveEnrolled, &liveRooted, &liveEnc, &livePasscode, &liveBio)

	if total == 0 && liveTotal > 0 {
		total = liveTotal
		enrolled = liveEnrolled
		rooted = liveRooted
		encEnabled = liveEnc
		screenLock = livePasscode
		bio = liveBio
		if summary, serr := services.GetComplianceSummary(c.Request.Context(), tid); serr == nil {
			compliant = summary.Compliant
			nonCompliant = summary.NonCompliant
		}
	}

	fmt.Fprintf(&ctx, "Fleet: %d devices total, %d enrolled, avg risk score %.0f/100\n", total, enrolled, avgRisk)
	fmt.Fprintf(&ctx, "Compliance: %d compliant, %d non-compliant\n", compliant, nonCompliant)
	fmt.Fprintf(&ctx, "Security posture: %d rooted/jailbroken, %d lost, %d quarantined\n", rooted, lost, quarantined)
	fmt.Fprintf(&ctx, "Policy coverage: %d encrypted, %d with screen lock, %d with biometric enabled\n", encEnabled, screenLock, bio)

	pr, _ := db.Query(`SELECT platform, COUNT(*), COALESCE(AVG(risk_score),0) FROM mdme_devices WHERE tenant_id=$1 GROUP BY platform ORDER BY COUNT(*) DESC`, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	hasPlatformRows := false
	if pr != nil {
		for pr.Next() {
			var p string
			var cnt int
			var risk float64
			pr.Scan(&p, &cnt, &risk) // #nosec G104 -- error is intentionally ignored at this call site
			if !hasPlatformRows {
				ctx.WriteString("By platform:\n")
				hasPlatformRows = true
			}
			fmt.Fprintf(&ctx, "- %s: %d devices, avg risk %.0f\n", p, cnt, risk)
		}
		pr.Close() // #nosec G104 -- error is intentionally ignored at this call site
	}
	if !hasPlatformRows && liveTotal > 0 {
		lpr, _ := db.Query(`SELECT platform, COUNT(*) FROM mdm_devices WHERE tenant_id=$1 GROUP BY platform ORDER BY COUNT(*) DESC`, tid) // #nosec G104 -- error is intentionally ignored at this call site
		if lpr != nil {
			ctx.WriteString("By platform (enrolled agents):\n")
			for lpr.Next() {
				var p string
				var cnt int
				lpr.Scan(&p, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
				fmt.Fprintf(&ctx, "- %s: %d enrolled device(s)\n", p, cnt)
			}
			lpr.Close() // #nosec G104 -- error is intentionally ignored at this call site
		}
	}

	// #nosec G104 -- error is intentionally ignored at this call site
	ar, _ := db.Query(`SELECT app_name, status, COUNT(DISTINCT device_id) FROM mdme_apps
		WHERE tenant_id=$1 AND status IN ('blocked','risky') GROUP BY app_name, status ORDER BY COUNT(DISTINCT device_id) DESC LIMIT 10`, tidStr)
	if ar != nil {
		ctx.WriteString("Flagged applications:\n")
		for ar.Next() {
			var app, status string
			var cnt int
			ar.Scan(&app, &status, &cnt) // #nosec G104 -- error is intentionally ignored at this call site
			fmt.Fprintf(&ctx, "- %s (%s) on %d device(s)\n", app, status, cnt)
		}
		ar.Close() // #nosec G104 -- error is intentionally ignored at this call site
	}

	if body.DeviceID != "" {
		var devName, devPlatform, devCompliance string
		var devRisk int
		var devRooted, devLost bool
		err := db.QueryRow(`SELECT device_name, platform, compliance_status, risk_score, rooted, is_lost
			FROM mdme_devices WHERE tenant_id=$1 AND device_id=$2`, tidStr, body.DeviceID).
			Scan(&devName, &devPlatform, &devCompliance, &devRisk, &devRooted, &devLost)
		if err == nil {
			fmt.Fprintf(&ctx, "\nFocus device: %s (%s), compliance=%s, risk=%d, rooted=%v, lost=%v\n",
				devName, devPlatform, devCompliance, devRisk, devRooted, devLost)
		}
	}

	mdmctx := ctx.String()

	var task string
	switch body.Action {
	case "device_health_summary":
		task = "Write a fleet device health summary: overview, health score assessment, platform breakdown, current concerns, and recommended actions."
	case "risk_assessment":
		task = "Write an MDM fleet risk assessment: overall risk level, high-risk segments (by platform/ownership), and top risk factors with recommendations."
	case "compliance_recommendations":
		task = "Write compliance improvement recommendations: gap analysis of non-compliant devices, grouped by urgency (critical/high/medium priority), and policy recommendations."
	case "security_policy_suggestions":
		task = "Suggest security policy improvements for this fleet (password, screen lock, platform-specific, certificate policy), grounded in the current posture shown."
	case "application_risk_analysis":
		task = "Analyze the flagged/blocked/risky applications on the fleet and recommend actions."
	case "lost_device_guidance":
		task = "Write a lost/stolen device response guide with immediate, short-term, and if-not-recovered steps. If a focus device is given, tailor it to that device."
	default:
		body.Action = "device_health_summary"
		task = "Write a fleet device health summary: overview, health score assessment, platform breakdown, current concerns, and recommended actions."
	}

	prompt := fmt.Sprintf(`You are an MDM (mobile device management) analyst reviewing this organization's real fleet data.

%s

Task: %s

Base your answer strictly on the data above — do not invent specific device counts, app names, or figures not present in the data. Respond in plain text (no markdown headers), suitable for direct display to the user.`, mdmctx, task)

	llmCfg, llmConfigured := resolveTenantLLMConfig(tid)
	if llmConfigured {
		if resp, err := services.CallLLMWithConfig(prompt, llmCfg); err == nil && strings.TrimSpace(resp) != "" {
			c.JSON(http.StatusOK, gin.H{"response": strings.TrimSpace(resp), "action": body.Action})
			return
		}
	}

	// Deterministic telemetry summary fallback when no LLM provider is configured or reachable
	fallback := fmt.Sprintf(
		"MDM Fleet Telemetry Summary (%s)\n\n%s\nRecommended Next Steps:\n- Verify all enrolled devices enforce storage encryption and screen lock policies under MDM → Policies.\n- Investigate any rooted/jailbroken or non-compliant devices under MDM → Compliance and Threats.\n- Configure an LLM provider in Settings → AI → Models for narrative AI recommendations.",
		strings.ReplaceAll(body.Action, "_", " "),
		strings.TrimSpace(mdmctx),
	)
	c.JSON(http.StatusOK, gin.H{"response": fallback, "action": body.Action})
}

// ── Reports ───────────────────────────────────────────────────────────────────

func GetMDMEReports(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)

	var reports []map[string]interface{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT report_id,title,report_type,generated_by,format,size_bytes,device_count,created_at,COALESCE(summary,'')
		FROM mdme_reports WHERE tenant_id=$1 ORDER BY created_at DESC`, tidStr)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id, title, rtype, by, format, summary string
			var sizeB int64
			var cnt int
			var ca *string
			if err := rows.Scan(&id, &title, &rtype, &by, &format, &sizeB, &cnt, &ca, &summary); err == nil {
				reports = append(reports, map[string]interface{}{
					"report_id": id, "title": title, "report_type": rtype,
					"generated_by": by, "format": format, "size_bytes": sizeB,
					"device_count": cnt, "created_at": ca, "summary": summary,
				})
			}
		}
	}
	if reports == nil {
		reports = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, reports)
}

// generateMDMEReportSummary grounds a real, LLM-written executive summary
// in this tenant's real fleet metrics, falling back to a plain numeric
// sentence if the LLM is unreachable.
func generateMDMEReportSummary(ctx context.Context, tid int, title, reportType string, deviceCount int, useLiveFallback bool) string {
	db := database.DB
	tidStr := fmt.Sprintf("%d", tid)
	var compliant, nonCompliant, rooted, lost int
	var avgRisk float64
	if useLiveFallback {
		db.QueryRow(`SELECT COUNT(*) FROM mdm_devices WHERE tenant_id=$1 AND is_jailbroken=TRUE`, tid).Scan(&rooted) // #nosec G104 -- error is intentionally ignored at this call site
		if summary, err := services.GetComplianceSummary(ctx, tid); err == nil {
			compliant = summary.Compliant
			nonCompliant = summary.NonCompliant
		}
	} else {
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND compliance_status='compliant'`, tidStr).Scan(&compliant)        // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND compliance_status='non_compliant'`, tidStr).Scan(&nonCompliant) // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND (rooted=TRUE OR jailbroken=TRUE)`, tidStr).Scan(&rooted)        // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1 AND is_lost=TRUE`, tidStr).Scan(&lost)                              // #nosec G104 -- error is intentionally ignored at this call site
		db.QueryRow(`SELECT COALESCE(AVG(risk_score),0) FROM mdme_devices WHERE tenant_id=$1`, tidStr).Scan(&avgRisk)                         // #nosec G104 -- error is intentionally ignored at this call site
	}

	prompt := fmt.Sprintf(`You are an MDM analyst writing a %s report titled %q. Real current fleet metrics: %d devices total, %d compliant, %d non-compliant, %d rooted/jailbroken, %d lost, average risk score %.0f/100.

Write a 2-4 sentence executive summary grounded strictly in these numbers. Do not invent specific device names or figures not present above. Respond in plain text, no markdown.`,
		reportType, title, deviceCount, compliant, nonCompliant, rooted, lost, avgRisk)

	if llmCfg, ok := resolveTenantLLMConfig(tid); ok {
		if resp, err := services.CallLLMWithConfig(prompt, llmCfg); err == nil && strings.TrimSpace(resp) != "" {
			return strings.TrimSpace(resp)
		}
	}
	return fmt.Sprintf("%d devices in fleet (%d compliant, %d non-compliant, %d rooted/jailbroken, %d lost). Average risk score %.0f/100.",
		deviceCount, compliant, nonCompliant, rooted, lost, avgRisk)
}

func PostMDMEReport(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	actor := usernameFromContext(c)

	var body struct {
		Title      string `json:"title"`
		ReportType string `json:"report_type"`
		Format     string `json:"format"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Title) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "title is required"})
		return
	}
	body.Title = strings.TrimSpace(body.Title)
	if strings.TrimSpace(body.ReportType) == "" {
		body.ReportType = "fleet_summary"
	}
	if body.Format == "" {
		body.Format = "pdf"
	}
	id := mdmeID("MDME-RPT")
	var cnt int
	db.QueryRow(`SELECT COUNT(*) FROM mdme_devices WHERE tenant_id=$1`, tidStr).Scan(&cnt) // #nosec G104 -- error is intentionally ignored at this call site
	useLiveFallback := false
	if cnt == 0 {
		var liveCnt int
		db.QueryRow(`SELECT COUNT(*) FROM mdm_devices WHERE tenant_id=$1`, tid).Scan(&liveCnt) // #nosec G104 -- error is intentionally ignored at this call site
		if liveCnt > 0 {
			cnt = liveCnt
			useLiveFallback = true
		}
	}

	summary := generateMDMEReportSummary(c.Request.Context(), tid, body.Title, body.ReportType, cnt, useLiveFallback)
	sizeB := int64(len(summary))

	_, err := db.Exec(`INSERT INTO mdme_reports (tenant_id,report_id,title,report_type,generated_by,format,size_bytes,device_count,summary)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		tidStr, id, body.Title, body.ReportType, actor, body.Format, sizeB, cnt, summary)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create report"})
		return
	}
	mdmeAudit(c.Request.Context(), tid, "report_generated", "report", id, body.Title, actor, fmt.Sprintf("type:%s devices:%d", body.ReportType, cnt))
	mdmeNotify(tid, "report_ready", "MDM Report Ready: "+body.Title, "Your MDM report has been generated and is ready for review.", "info", "")
	c.JSON(http.StatusOK, gin.H{"report_id": id, "device_count": cnt, "summary": summary})
}

func DeleteMDMEReport(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	reportID := c.Param("id")
	actor := usernameFromContext(c)

	db.Exec(`DELETE FROM mdme_reports WHERE tenant_id=$1 AND report_id=$2`, tidStr, reportID) // #nosec G104 -- error is intentionally ignored at this call site
	mdmeAudit(c.Request.Context(), tid, "report_deleted", "report", reportID, reportID, actor, "")
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

// ── Notifications ─────────────────────────────────────────────────────────────

func GetMDMENotifications(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	limit := parseLimit(c, 50)

	var notifs []map[string]interface{}
	// #nosec G104 -- error is intentionally ignored at this call site
	rows, _ := db.Query(`SELECT id,event_type,title,message,severity,device_id,read,created_at
		FROM mdme_notifications WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2`, tidStr, limit)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var id int
			var etype, title, msg, sev string
			var devID *string
			var read bool
			var ca *string
			if err := rows.Scan(&id, &etype, &title, &msg, &sev, &devID, &read, &ca); err == nil {
				notifs = append(notifs, map[string]interface{}{
					"id": id, "event_type": etype, "title": title, "message": msg,
					"severity": sev, "device_id": devID, "read": read, "created_at": ca,
				})
			}
		}
	}
	if notifs == nil {
		notifs = []map[string]interface{}{}
	}
	c.JSON(http.StatusOK, notifs)
}

func PatchMDMENotificationsRead(c *gin.Context) {
	db := database.DB
	tid := tenantIDFromContext(c)
	tidStr := fmt.Sprintf("%d", tid)
	db.Exec(`UPDATE mdme_notifications SET read=TRUE WHERE tenant_id=$1`, tidStr) // #nosec G104 -- error is intentionally ignored at this call site
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// ── Audit ─────────────────────────────────────────────────────────────────────

func GetMDMEAudit(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	tenantID := tenantIDFromContext(c)
	result, err := readMDMETenantJSON(c.Request.Context(), tenantID, `
		SELECT to_json(ARRAY(
			SELECT row_to_json(entry) FROM (
				SELECT action, object_type, object_id, object_name, actor, ip_address, details,
					created_at AT TIME ZONE 'UTC' AS created_at
				FROM mdme_audit WHERE tenant_id=$1
				ORDER BY created_at DESC NULLS LAST, id DESC LIMIT $2
			) entry
		))`, fmt.Sprint(tenantID), parseLimit(c, 100))
	if err != nil {
		slog.Error("extended MDM audit read failed", "error", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "unable to load extended MDM audit history"})
		return
	}
	c.JSON(http.StatusOK, result)
}
