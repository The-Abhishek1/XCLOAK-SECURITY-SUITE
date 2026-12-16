package repositories

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// Older agent binaries return failed isolation results with status completed.
const isolationTaskStatusSQL = `CASE WHEN status='completed' AND (result LIKE 'isolate failed: %'
	OR result LIKE 'task timed out %' OR result LIKE 'task failed: %' OR result LIKE 'unknown task type%') THEN 'failed' ELSE status END`

type EndpointIsolationRequest struct {
	ID          int        `json:"id"`
	Action      string     `json:"action"`
	Status      string     `json:"status"`
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

type EndpointSecurityEvidence struct {
	Agent            models.Agent
	Desktop          models.DesktopPosture
	DesktopAt        *time.Time
	MobileAt         *time.Time
	MobileEncrypted  *bool
	MobileScreenLock *bool
	MobileRooted     *bool
	MobileDeveloper  *bool
	MobileVPN        *bool
	MobileUSB        *bool
	MobilePatch      *string
	IsolationRequest *EndpointIsolationRequest
}

// GetEndpointSecurityEvidence reads the endpoint, enrolled mobile evidence,
// and latest isolation request in a single tenant-scoped statement.
func GetEndpointSecurityEvidence(ctx context.Context, tenantID, agentID int) (EndpointSecurityEvidence, error) {
	var evidence EndpointSecurityEvidence
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var desktop []byte
		var lastSeen *time.Time
		var taskID *int
		var task EndpointIsolationRequest
		err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(a.platform_category, 'other'), a.last_seen AT TIME ZONE 'UTC', a.credential_rotated_at,
			       `+MDMOfflineSQL+`, a.desktop_posture, a.desktop_posture_at,
			       mobile.last_check_in, mobile.is_encrypted, mobile.has_passcode,
			       mobile.is_jailbroken, mobile.developer_mode_on, mobile.vpn_active, mobile.usb_debugging_enabled,
			       NULLIF(mobile.security_patch_level,''), iso.id, COALESCE(iso.task_type,''),
			       COALESCE(iso.task_status,''), iso.created_at AT TIME ZONE 'UTC', iso.completed_at AT TIME ZONE 'UTC'
			FROM agents a
			LEFT JOIN LATERAL (
				SELECT last_check_in, is_encrypted, has_passcode, is_jailbroken, developer_mode_on,
				       vpn_active, usb_debugging_enabled, security_patch_level
				FROM mdm_devices WHERE agent_id=a.id AND tenant_id=a.tenant_id AND platform='android'
				ORDER BY last_check_in DESC NULLS LAST, id DESC LIMIT 1
			) mobile ON a.platform_category='android'
			LEFT JOIN LATERAL (
				SELECT id, task_type, created_at, completed_at, `+isolationTaskStatusSQL+` AS task_status
				FROM agent_tasks WHERE agent_id=a.id AND tenant_id=a.tenant_id
				  AND task_type IN ('isolate_host','de_isolate')
				ORDER BY created_at DESC NULLS LAST, id DESC LIMIT 1
			) iso ON TRUE
			WHERE a.tenant_id=$1 AND a.id=$2`, tenantID, agentID).Scan(
			&evidence.Agent.PlatformCategory, &lastSeen, &evidence.Agent.CredentialRotatedAt, &evidence.Agent.MDMOffline,
			&desktop, &evidence.DesktopAt, &evidence.MobileAt, &evidence.MobileEncrypted,
			&evidence.MobileScreenLock, &evidence.MobileRooted, &evidence.MobileDeveloper, &evidence.MobileVPN,
			&evidence.MobileUSB, &evidence.MobilePatch, &taskID, &task.Action, &task.Status, &task.RequestedAt, &task.CompletedAt)
		if err != nil {
			return err
		}
		if lastSeen != nil {
			evidence.Agent.LastSeen = *lastSeen
		}
		if len(desktop) > 0 {
			if err := json.Unmarshal(desktop, &evidence.Desktop); err != nil {
				return err
			}
		}
		if taskID != nil {
			task.ID = *taskID
			evidence.IsolationRequest = &task
		}
		return nil
	})
	return evidence, err
}
