package services

// MDM (Mobile Device Management) service.
//
// Covers:
//   • Device enrollment / inventory
//   • Compliance policy evaluation (8 rule types)
//   • Remote command queue (lock, wipe, sync, push_profile, …)
//   • Configuration profile management and deployment tracking
//
// Enrolled Android agents claim commands through their authenticated poll.
//
// Compliance rule types:
//   encryption_required     is_encrypted = true
//   passcode_required       has_passcode = true
//   jailbreak_not_allowed   is_jailbroken = false
//   developer_mode_off      developer_mode_on = false
//   firewall_required       firewall_enabled = true
//   min_os_version          os_version >= value  (semver-aware)
//   enrollment_type_req     enrollment_type == value
//   supervised_required     is_supervised = true

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// ── Domain types ──────────────────────────────────────────────────────────────

type MDMDevice struct {
	ID                  int        `json:"id"`
	TenantID            int        `json:"tenant_id"`
	AgentID             *int       `json:"agent_id,omitempty"`
	UDID                string     `json:"udid"`
	DeviceIdentity      string     `json:"-"`
	SerialNumber        string     `json:"serial_number"`
	DeviceName          string     `json:"device_name"`
	Model               string     `json:"model"`
	Platform            string     `json:"platform"`
	OSVersion           string     `json:"os_version"`
	BuildVersion        string     `json:"build_version"`
	OwnerEmail          string     `json:"owner_email"`
	EnrollmentType      string     `json:"enrollment_type"`
	IsSupervised        bool       `json:"is_supervised"`
	IsPersonal          bool       `json:"is_personal"`
	EnrolledAt          time.Time  `json:"enrolled_at"`
	LastCheckIn         *time.Time `json:"last_check_in,omitempty"`
	Status              string     `json:"status"`
	IsEncrypted         *bool      `json:"is_encrypted,omitempty"`
	HasPasscode         *bool      `json:"has_passcode,omitempty"`
	PasscodeCompliant   *bool      `json:"passcode_compliant,omitempty"`
	IsJailbroken        *bool      `json:"is_jailbroken,omitempty"`
	DeveloperModeOn     *bool      `json:"developer_mode_on,omitempty"`
	FirewallEnabled     *bool      `json:"firewall_enabled,omitempty"`
	ComplianceStatus    string     `json:"compliance_status"`
	ComplianceCheckedAt *time.Time `json:"compliance_checked_at,omitempty"`
	PushToken           string     `json:"push_token,omitempty"`

	// Posture snapshot (Android agent) — set on enroll and refreshed on
	// every check-in.
	Manufacturer          string     `json:"manufacturer,omitempty"`
	Hardware              string     `json:"hardware,omitempty"`
	SecurityPatchLevel    string     `json:"security_patch_level,omitempty"`
	AndroidSDKVersion     *int       `json:"android_sdk_version,omitempty"`
	USBDebuggingEnabled   *bool      `json:"usb_debugging_enabled,omitempty"`
	UnknownSourcesEnabled *bool      `json:"unknown_sources_enabled,omitempty"`
	VPNActive             *bool      `json:"vpn_active,omitempty"`
	BatteryLevel          *int       `json:"battery_level,omitempty"`
	BatteryCharging       *bool      `json:"battery_charging,omitempty"`
	NetworkType           string     `json:"network_type,omitempty"`
	WifiSSID              string     `json:"wifi_ssid,omitempty"`
	StorageTotalGB        *float64   `json:"storage_total_gb,omitempty"`
	StorageFreeGB         *float64   `json:"storage_free_gb,omitempty"`
	RAMTotalMB            *int       `json:"ram_total_mb,omitempty"`
	BuildFingerprint      string     `json:"build_fingerprint,omitempty"`
	BiometricEnrolled     *bool      `json:"biometric_enrolled,omitempty"`
	SystemAppCount        int        `json:"system_app_count,omitempty"`
	HighRiskAppCount      int        `json:"high_risk_app_count,omitempty"`
	LastAppScanAt         *time.Time `json:"last_app_scan_at,omitempty"`
	AppSnapshotReceivedAt *time.Time `json:"app_snapshot_received_at,omitempty"`
	TotalAppCount         int        `json:"total_app_count"`
}

type MDMPolicy struct {
	ID          int             `json:"id"`
	TenantID    int             `json:"tenant_id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Platforms   []string        `json:"platforms"`
	IsActive    bool            `json:"is_active"`
	Rules       []MDMPolicyRule `json:"rules"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

type MDMPolicyRule struct {
	ID       int    `json:"id"`
	PolicyID int    `json:"policy_id"`
	RuleType string `json:"rule_type"`
	Value    string `json:"value"`
	Severity string `json:"severity"`
}

type MDMComplianceResult struct {
	PolicyID    int       `json:"policy_id"`
	PolicyName  string    `json:"policy_name"`
	RuleID      int       `json:"rule_id"`
	RuleType    string    `json:"rule_type"`
	Status      string    `json:"status"`
	ActualValue string    `json:"actual_value"`
	Severity    string    `json:"severity"`
	CheckedAt   time.Time `json:"checked_at"`
}

type MDMCommand struct {
	ID             int            `json:"id"`
	TenantID       int            `json:"tenant_id"`
	DeviceID       int            `json:"device_id"`
	CommandType    string         `json:"command_type"`
	Payload        map[string]any `json:"payload"`
	Status         string         `json:"status"`
	QueuedBy       *int           `json:"queued_by,omitempty"`
	QueuedAt       time.Time      `json:"queued_at"`
	SentAt         *time.Time     `json:"sent_at,omitempty"`
	AcknowledgedAt *time.Time     `json:"acknowledged_at,omitempty"`
	ErrorMsg       string         `json:"error_msg,omitempty"`
}

type MDMProfile struct {
	ID          int       `json:"id"`
	TenantID    int       `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Platform    string    `json:"platform"`
	ProfileType string    `json:"profile_type"`
	Content     string    `json:"content,omitempty"`
	IsActive    bool      `json:"is_active"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ── Device enrollment ─────────────────────────────────────────────────────────

// EnrollDevice inserts or updates a device by (tenant_id, udid).
// Dashboard records cannot change the enrollment of a linked agent.
func EnrollDevice(d MDMDevice) (int, error) {
	d.AgentID = nil
	ctx := context.Background()
	var id int
	err := database.WithTenantTx(ctx, d.TenantID, func(tx *sql.Tx) error {
		var err error
		id, err = upsertMDMDevice(ctx, tx, d, false)
		return err
	})
	return id, err
}

func upsertMDMDevice(ctx context.Context, tx *sql.Tx, d MDMDevice, selfEnrollment bool) (int, error) {
	var id int
	err := tx.QueryRowContext(ctx, `
		INSERT INTO mdm_devices
			(tenant_id, agent_id, udid, serial_number, device_name, model,
			 platform, os_version, build_version, owner_email, enrollment_type,
			 is_supervised, is_personal, push_token, status, last_check_in,
			 is_encrypted, has_passcode, passcode_compliant,
			 is_jailbroken, developer_mode_on, firewall_enabled,
			 manufacturer, hardware, security_patch_level, android_sdk_version,
			 usb_debugging_enabled, unknown_sources_enabled, vpn_active,
			 battery_level, battery_charging, network_type, wifi_ssid,
			 storage_total_gb, storage_free_gb, ram_total_mb,
			 build_fingerprint, biometric_enrolled, device_identity)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'enrolled',NOW(),
		        $15,$16,$17,$18,$19,$20,
		        $21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,NULLIF($38, ''))
		ON CONFLICT (tenant_id, udid) DO UPDATE SET
			agent_id = CASE WHEN $37 THEN EXCLUDED.agent_id ELSE mdm_devices.agent_id END,
			serial_number      = EXCLUDED.serial_number,
			device_name        = EXCLUDED.device_name,
			model              = EXCLUDED.model,
			os_version         = EXCLUDED.os_version,
			build_version      = EXCLUDED.build_version,
			owner_email        = COALESCE(NULLIF(EXCLUDED.owner_email,''), mdm_devices.owner_email),
			push_token         = COALESCE(NULLIF(EXCLUDED.push_token,''), mdm_devices.push_token),
			is_encrypted       = CASE WHEN $37 THEN EXCLUDED.is_encrypted ELSE COALESCE(EXCLUDED.is_encrypted, mdm_devices.is_encrypted) END,
			has_passcode       = CASE WHEN $37 THEN EXCLUDED.has_passcode ELSE COALESCE(EXCLUDED.has_passcode, mdm_devices.has_passcode) END,
			passcode_compliant = CASE WHEN $37 THEN EXCLUDED.passcode_compliant ELSE COALESCE(EXCLUDED.passcode_compliant, mdm_devices.passcode_compliant) END,
			is_jailbroken      = EXCLUDED.is_jailbroken,
			developer_mode_on  = EXCLUDED.developer_mode_on,
			firewall_enabled   = CASE WHEN $37 THEN EXCLUDED.firewall_enabled ELSE COALESCE(EXCLUDED.firewall_enabled, mdm_devices.firewall_enabled) END,
			manufacturer            = COALESCE(NULLIF(EXCLUDED.manufacturer,''), mdm_devices.manufacturer),
			hardware                = COALESCE(NULLIF(EXCLUDED.hardware,''), mdm_devices.hardware),
			security_patch_level    = COALESCE(NULLIF(EXCLUDED.security_patch_level,''), mdm_devices.security_patch_level),
			android_sdk_version     = COALESCE(EXCLUDED.android_sdk_version, mdm_devices.android_sdk_version),
			usb_debugging_enabled   = COALESCE(EXCLUDED.usb_debugging_enabled, mdm_devices.usb_debugging_enabled),
			unknown_sources_enabled = COALESCE(EXCLUDED.unknown_sources_enabled, mdm_devices.unknown_sources_enabled),
			vpn_active              = COALESCE(EXCLUDED.vpn_active, mdm_devices.vpn_active),
			battery_level           = COALESCE(EXCLUDED.battery_level, mdm_devices.battery_level),
			battery_charging        = COALESCE(EXCLUDED.battery_charging, mdm_devices.battery_charging),
			network_type            = COALESCE(NULLIF(EXCLUDED.network_type,''), mdm_devices.network_type),
			wifi_ssid               = COALESCE(NULLIF(EXCLUDED.wifi_ssid,''), mdm_devices.wifi_ssid),
			storage_total_gb        = COALESCE(EXCLUDED.storage_total_gb, mdm_devices.storage_total_gb),
			storage_free_gb         = COALESCE(EXCLUDED.storage_free_gb, mdm_devices.storage_free_gb),
			ram_total_mb            = COALESCE(EXCLUDED.ram_total_mb, mdm_devices.ram_total_mb),
			build_fingerprint       = COALESCE(NULLIF(EXCLUDED.build_fingerprint,''), mdm_devices.build_fingerprint),
			biometric_enrolled      = COALESCE(EXCLUDED.biometric_enrolled, mdm_devices.biometric_enrolled),
			status             = 'enrolled',
			device_identity    = CASE WHEN $37 THEN EXCLUDED.device_identity ELSE mdm_devices.device_identity END,
			last_check_in      = NOW()
		WHERE ($37 AND mdm_devices.status = 'unenrolled' AND mdm_devices.agent_id = EXCLUDED.agent_id)
		   OR (NOT $37 AND mdm_devices.agent_id IS NULL AND mdm_devices.status = 'enrolled')
		RETURNING id
	`, d.TenantID, d.AgentID, d.UDID, d.SerialNumber, d.DeviceName, d.Model,
		d.Platform, d.OSVersion, d.BuildVersion, d.OwnerEmail, d.EnrollmentType,
		d.IsSupervised, d.IsPersonal, d.PushToken,
		d.IsEncrypted, d.HasPasscode, d.PasscodeCompliant,
		d.IsJailbroken, d.DeveloperModeOn, d.FirewallEnabled,
		d.Manufacturer, d.Hardware, d.SecurityPatchLevel, d.AndroidSDKVersion,
		d.USBDebuggingEnabled, d.UnknownSourcesEnabled, d.VPNActive,
		d.BatteryLevel, d.BatteryCharging, d.NetworkType, d.WifiSSID,
		d.StorageTotalGB, d.StorageFreeGB, d.RAMTotalMB,
		d.BuildFingerprint, d.BiometricEnrolled, selfEnrollment, d.DeviceIdentity,
	).Scan(&id)
	return id, err
}

const mdmDeviceColumns = `
	id, tenant_id, agent_id, udid, serial_number, device_name, model,
	platform, os_version, build_version, owner_email, enrollment_type,
	is_supervised, is_personal, enrolled_at, last_check_in, status,
	is_encrypted, has_passcode, passcode_compliant,
	is_jailbroken, developer_mode_on, firewall_enabled,
	manufacturer, hardware, security_patch_level, android_sdk_version,
	usb_debugging_enabled, unknown_sources_enabled, vpn_active,
	battery_level, battery_charging, network_type, wifi_ssid,
	storage_total_gb, storage_free_gb, ram_total_mb,
	build_fingerprint, biometric_enrolled, system_app_count, high_risk_app_count, last_threat_scan_at,
	(SELECT a.captured_at FROM mdm_device_apps a
	 WHERE a.device_id = mdm_devices.id AND a.tenant_id = mdm_devices.tenant_id
	 ORDER BY a.captured_at DESC LIMIT 1),
	total_app_count
`

func getMDMDevice(ctx context.Context, tx *sql.Tx, deviceID, tenantID int) (*MDMDevice, error) {
	row := tx.QueryRowContext(ctx, `
		SELECT `+mdmDeviceColumns+`
		FROM mdm_devices WHERE id=$1 AND tenant_id=$2
	`, deviceID, tenantID)
	return scanDevice(row)
}

// listMDMDevices reads tenant inventory with optional filters.
func listMDMDevices(ctx context.Context, tx *sql.Tx, tenantID int, platform, status, ownerEmail string) ([]MDMDevice, error) {
	q := `
		SELECT ` + mdmDeviceColumns + `
		FROM mdm_devices
		WHERE tenant_id = $1
	`
	args := []any{tenantID}
	n := 2
	if platform != "" {
		q += fmt.Sprintf(" AND platform = $%d", n)
		args = append(args, platform)
		n++
	}
	if status != "" {
		q += fmt.Sprintf(" AND status = $%d", n)
		args = append(args, status)
		n++
	}
	if ownerEmail != "" {
		q += fmt.Sprintf(" AND LOWER(owner_email) = LOWER($%d)", n)
		args = append(args, ownerEmail)
		n++
	}
	q += " ORDER BY last_check_in DESC NULLS LAST, enrolled_at DESC, id DESC"

	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []MDMDevice{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

type deviceScanner interface {
	Scan(...any) error
}

func scanDevice(s deviceScanner) (*MDMDevice, error) {
	var d MDMDevice
	err := s.Scan(
		&d.ID, &d.TenantID, &d.AgentID, &d.UDID, &d.SerialNumber, &d.DeviceName, &d.Model,
		&d.Platform, &d.OSVersion, &d.BuildVersion, &d.OwnerEmail, &d.EnrollmentType,
		&d.IsSupervised, &d.IsPersonal, &d.EnrolledAt, &d.LastCheckIn, &d.Status,
		&d.IsEncrypted, &d.HasPasscode, &d.PasscodeCompliant,
		&d.IsJailbroken, &d.DeveloperModeOn, &d.FirewallEnabled,

		&d.Manufacturer, &d.Hardware, &d.SecurityPatchLevel, &d.AndroidSDKVersion,
		&d.USBDebuggingEnabled, &d.UnknownSourcesEnabled, &d.VPNActive,
		&d.BatteryLevel, &d.BatteryCharging, &d.NetworkType, &d.WifiSSID,
		&d.StorageTotalGB, &d.StorageFreeGB, &d.RAMTotalMB,
		&d.BuildFingerprint, &d.BiometricEnrolled, &d.SystemAppCount, &d.HighRiskAppCount,
		&d.LastAppScanAt, &d.AppSnapshotReceivedAt, &d.TotalAppCount,
	)
	return &d, err
}

// ── Command queue ─────────────────────────────────────────────────────────────

var ErrMDMRefreshPending = errors.New("a refresh of this type is already queued or awaiting acknowledgement")
var ErrMDMRefreshNotFound = errors.New("refresh request not found")
var ErrMDMRefreshCompleted = errors.New("this refresh request has already ended")

const (
	MDMCollectPosture = "collect_posture"
	MDMCollectApps    = "collect_apps"
)

// QueueCommand creates a pending MDM command for a device.
func QueueCommand(tenantID, deviceID, userID int, commandType string, payload map[string]any) (int, error) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var id int
	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		var status MDMEnrollmentStatus
		var platform string
		var agentID *int
		err := tx.QueryRow(`
			SELECT status, platform, agent_id FROM mdm_devices WHERE id=$1 AND tenant_id=$2 FOR NO KEY UPDATE
		`, deviceID, tenantID).Scan(&status, &platform, &agentID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMDMDeviceNotFound
		}
		if err != nil {
			return err
		}
		if status != MDMEnrolled {
			return ErrMDMEnrollmentConflict
		}
		if commandType == MDMCollectPosture || commandType == MDMCollectApps {
			if platform != "android" || agentID == nil {
				return ErrMDMEnrollmentConflict
			}
			var pending bool
			err := tx.QueryRow(`
				SELECT EXISTS (SELECT 1 FROM mdm_commands
					WHERE tenant_id=$1 AND device_id=$2 AND command_type=$3 AND status IN ('pending','sent'))
			`, tenantID, deviceID, commandType).Scan(&pending)
			if err != nil {
				return err
			}
			if pending {
				return ErrMDMRefreshPending
			}
		}
		return tx.QueryRow(`
			INSERT INTO mdm_commands
				(tenant_id, device_id, command_type, payload, queued_by)
			VALUES ($1,$2,$3,$4,$5)
			RETURNING id
		`, tenantID, deviceID, commandType, payloadJSON, nullableUserID(userID)).Scan(&id)
	})
	if err == nil {
		log.Printf("[MDM] command queued: type=%s device=%d tenant=%d", commandType, deviceID, tenantID)
	}
	return id, err
}

// CancelMDMRefresh stops further delivery of a read-only refresh.
func CancelMDMRefresh(ctx context.Context, tenantID, deviceID, commandID int, actor string) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var status string
		err := tx.QueryRowContext(ctx, `
			SELECT status FROM mdm_commands
			WHERE id=$1 AND tenant_id=$2 AND device_id=$3 AND command_type IN ($4,$5)
			FOR UPDATE
		`, commandID, tenantID, deviceID, MDMCollectPosture, MDMCollectApps).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMDMRefreshNotFound
		}
		if err != nil {
			return err
		}
		switch status {
		case "cancelled":
			return nil
		case "pending", "sent":
		default:
			return ErrMDMRefreshCompleted
		}

		if _, err := tx.ExecContext(ctx, `
			UPDATE mdm_commands SET status='cancelled', error_msg='Cancelled by operator'
			WHERE id=$1 AND tenant_id=$2 AND device_id=$3
		`, commandID, tenantID, deviceID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO audit_logs (tenant_id, action, details, username)
			VALUES ($1, 'MDM_REFRESH_CANCELLED', $2, left($3,100))
		`, tenantID, fmt.Sprintf("device_id=%d command_id=%d previous=%s", deviceID, commandID, status), actor)
		return err
	})
}

// ListCommands reads from the writer so operators can see the latest command state.
func ListCommands(ctx context.Context, deviceID, tenantID, limit int) ([]MDMCommand, error) {
	var commands []MDMCommand
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var ownerID int
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM mdm_devices WHERE id=$1 AND tenant_id=$2`, deviceID, tenantID,
		).Scan(&ownerID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMDMDeviceNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT id, tenant_id, device_id, command_type, payload, status,
			       queued_by, queued_at, sent_at, acknowledged_at, error_msg
			FROM mdm_commands
			WHERE device_id=$1 AND tenant_id=$2
			ORDER BY (command_type IN ($4,$5) AND status IN ('pending','sent')) DESC, queued_at DESC, id DESC
			LIMIT $3
		`, deviceID, tenantID, limit, MDMCollectPosture, MDMCollectApps)
		if err != nil {
			return err
		}
		defer rows.Close()
		commands, err = scanMDMCommands(rows)
		return err
	})
	return commands, err
}

func scanMDMCommands(rows *sql.Rows) ([]MDMCommand, error) {
	out := []MDMCommand{}
	for rows.Next() {
		var c MDMCommand
		var payloadJSON []byte
		if err := rows.Scan(&c.ID, &c.TenantID, &c.DeviceID, &c.CommandType, &payloadJSON,
			&c.Status, &c.QueuedBy, &c.QueuedAt, &c.SentAt, &c.AcknowledgedAt, &c.ErrorMsg); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(payloadJSON, &c.Payload); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AcknowledgeCommand records a result only for a command already sent to this device.
func AcknowledgeCommand(ctx context.Context, commandID int, agent *models.Agent, success bool, errMsg string) error {
	status := "acknowledged"
	if !success {
		status = "failed"
	}
	return database.WithTenantTx(ctx, agent.TenantID, func(tx *sql.Tx) error {
		if err := lockMobileAgentCredential(ctx, tx, agent); err != nil {
			return err
		}
		var id int
		return tx.QueryRowContext(ctx, `
			UPDATE mdm_commands AS c
			SET status=$1, acknowledged_at=COALESCE(c.acknowledged_at,NOW()), error_msg=$2
			FROM mdm_devices AS d
			WHERE c.id=$3 AND c.tenant_id=$4 AND c.device_id=d.id AND d.tenant_id=c.tenant_id
			  AND d.status='enrolled' AND d.agent_id=$5
			  AND (c.status='sent' OR (c.status=$1 AND c.error_msg=$2))
			RETURNING c.id
		`, status, errMsg, commandID, agent.TenantID, agent.ID).Scan(&id)
	})
}

// ── Profile management ────────────────────────────────────────────────────────

func CreateProfile(p MDMProfile) (int, error) {
	var id int
	err := database.WithTenantTx(context.Background(), p.TenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			INSERT INTO mdm_profiles
				(tenant_id, name, description, platform, profile_type, content, is_active)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
			RETURNING id
		`, p.TenantID, p.Name, p.Description, p.Platform, p.ProfileType, p.Content, p.IsActive,
		).Scan(&id)
	})
	return id, err
}

func ListProfiles(tenantID int) ([]MDMProfile, error) {
	rows, err := database.RDB().Query(`
		SELECT id, tenant_id, name, description, platform, profile_type, is_active, created_at, updated_at
		FROM mdm_profiles
		WHERE tenant_id=$1
		ORDER BY name
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []MDMProfile{}
	for rows.Next() {
		var p MDMProfile
		if rows.Scan(&p.ID, &p.TenantID, &p.Name, &p.Description,
			&p.Platform, &p.ProfileType, &p.IsActive, &p.CreatedAt, &p.UpdatedAt) == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

// DeployProfileToDevices queues push_profile commands for all enrolled devices
// on the matching platform. Returns the number of devices targeted.
func DeployProfileToDevices(profileID, tenantID, userID int) (int, error) {
	var profile MDMProfile
	err := database.RDB().QueryRow(`
		SELECT id, tenant_id, platform, name FROM mdm_profiles WHERE id=$1 AND tenant_id=$2`,
		profileID, tenantID,
	).Scan(&profile.ID, &profile.TenantID, &profile.Platform, &profile.Name)
	if err != nil {
		return 0, fmt.Errorf("profile not found")
	}

	q := `SELECT id FROM mdm_devices WHERE tenant_id=$1 AND status='enrolled'`
	args := []any{tenantID}
	if profile.Platform != "all" {
		q += ` AND platform=$2`
		args = append(args, profile.Platform)
	}

	count := 0
	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var deviceID int
			if rows.Scan(&deviceID) != nil {
				continue
			}
			// Upsert deployment record.
			// #nosec G104 -- error is intentionally ignored at this call site
			tx.Exec(`
				INSERT INTO mdm_profile_deployments (profile_id, device_id, status)
				VALUES ($1,$2,'pending')
				ON CONFLICT (profile_id, device_id) DO UPDATE SET status='pending', deployed_at=NOW()
			`, profileID, deviceID)
			// Queue push command.
			QueueCommand(tenantID, deviceID, userID, "push_profile", // #nosec G104 -- error is intentionally ignored at this call site
				map[string]any{"profile_id": profileID, "profile_name": profile.Name})
			count++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func nullableUserID(id int) any {
	if id == 0 {
		return nil
	}
	return id
}
