package services

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

var (
	ErrMDMDeviceNotFound     = errors.New("device not found")
	ErrMDMEnrollmentConflict = errors.New("action is unavailable for the current enrollment state")
)

type MDMEnrollmentStatus string

const (
	MDMBlocked    MDMEnrollmentStatus = "blocked"
	MDMEnrolled   MDMEnrollmentStatus = "enrolled"
	MDMUnenrolled MDMEnrollmentStatus = "unenrolled"
)

// ChangeMDMEnrollment changes access, command state and audit history together.
func ChangeMDMEnrollment(ctx context.Context, tenantID, deviceID int, next MDMEnrollmentStatus, actor string, self *models.Agent) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var agentID int
		err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(agent_id, 0) FROM mdm_devices WHERE tenant_id=$1 AND id=$2
		`, tenantID, deviceID).Scan(&agentID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMDMDeviceNotFound
		}
		if err != nil {
			return err
		}

		// Check-in and re-enrollment also lock the agent before the MDM record.
		var digest []byte
		if agentID != 0 {
			if err := tx.QueryRowContext(ctx, `
				SELECT token_digest FROM agents WHERE tenant_id=$1 AND id=$2 FOR NO KEY UPDATE
			`, tenantID, agentID).Scan(&digest); err != nil {
				return err
			}
		}
		var current MDMEnrollmentStatus
		var linkedID int
		err = tx.QueryRowContext(ctx, `
			SELECT status, COALESCE(agent_id, 0) FROM mdm_devices WHERE tenant_id=$1 AND id=$2 FOR NO KEY UPDATE
		`, tenantID, deviceID).Scan(&current, &linkedID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMDMDeviceNotFound
		}
		if err != nil {
			return err
		}
		if self != nil && (next != MDMUnenrolled || agentID != self.ID || len(digest) == 0 || !bytes.Equal(digest, self.CredentialDigest)) {
			return ErrMDMDeviceNotFound
		}
		if linkedID != agentID {
			return ErrMDMEnrollmentConflict
		}
		if current == next {
			return nil
		}
		switch next {
		case MDMBlocked:
			if current != MDMEnrolled && current != "pending" {
				return ErrMDMEnrollmentConflict
			}
		case MDMEnrolled:
			if current != MDMBlocked || (agentID != 0 && len(digest) == 0) {
				return ErrMDMEnrollmentConflict
			}
		case MDMUnenrolled:
		default:
			return ErrMDMEnrollmentConflict
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE mdm_devices SET status=$3::varchar, push_token=CASE WHEN $3::varchar='unenrolled' THEN '' ELSE push_token END
			WHERE tenant_id=$1 AND id=$2
		`, tenantID, deviceID, next); err != nil {
			return err
		}
		if next != MDMEnrolled {
			if _, err := tx.ExecContext(ctx, `
				UPDATE agents SET status='offline', token_digest=CASE WHEN $3 THEN NULL ELSE token_digest END
				WHERE tenant_id=$1 AND id=$2
			`, tenantID, agentID, next == MDMUnenrolled); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE mdm_commands SET status='cancelled', error_msg=$3
				WHERE tenant_id=$1 AND device_id=$2 AND status IN ('pending','sent')
			`, tenantID, deviceID, "Device enrollment is "+string(next)); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO audit_logs (tenant_id, action, details, username)
			VALUES ($1, 'MDM_ENROLLMENT_CHANGED', $2, left($3, 100))
		`, tenantID, fmt.Sprintf("device_id=%d agent_id=%d previous=%s status=%s", deviceID, agentID, current, next), actor)
		return err
	})
}
