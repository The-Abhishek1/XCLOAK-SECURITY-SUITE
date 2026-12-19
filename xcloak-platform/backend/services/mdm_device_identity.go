package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/lib/pq"

	"xcloak-platform/database"
)

var (
	ErrMobileEnrollmentRejected  = errors.New("invalid, expired, or exhausted mobile enrollment grant")
	ErrMobileRecoveryUnavailable = errors.New("recovery requires the latest grant for an unenrolled Android device")
	ErrMobileIdentityConflict    = errors.New("this Android identity is already linked or differs from the enrolled device")
	ErrMobileCheckInDenied       = errors.New("the device is unavailable for this agent")
	ErrMobileGrantNotFound       = errors.New("mobile enrollment grant not found")
)

var mobileIdentityFormat = regexp.MustCompile(`^(android|ios)-v1:[0-9a-f]{64}$`)

func ValidMobileDeviceIdentity(identity string) bool {
	return mobileIdentityFormat.MatchString(identity)
}

type EnrollmentToken struct {
	ID             int        `json:"id"`
	TenantID       int        `json:"tenant_id"`
	Token          string     `json:"token,omitempty"`
	Label          string     `json:"label"`
	Platform       string     `json:"platform"`
	UsedCount      int        `json:"used_count"`
	MaxUses        *int       `json:"max_uses"`
	ExpiresAt      *time.Time `json:"expires_at"`
	CreatedBy      *int       `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	TargetDeviceID *int       `json:"target_device_id,omitempty"`
	Status         string     `json:"status"`
}

func CreateEnrollmentToken(ctx context.Context, tenantID, createdBy, targetID int, label, platform string, maxUses int, ttl time.Duration, actor string) (EnrollmentToken, error) {
	token, err := generateToken()
	if err != nil {
		return EnrollmentToken{}, err
	}
	raw := "xck-enroll-" + token
	digest := sha256.Sum256([]byte(raw))
	var grant EnrollmentToken
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var target *int
		var version *int64
		if targetID != 0 {
			var next int64
			var found int
			err := tx.QueryRowContext(ctx, `
				UPDATE mdm_devices SET recovery_version=recovery_version+1
				WHERE tenant_id=$1 AND id=$2 AND platform='android'
				  AND status='unenrolled' AND agent_id IS NOT NULL
				RETURNING id,recovery_version
			`, tenantID, targetID).Scan(&found, &next)
			if errors.Is(err, sql.ErrNoRows) {
				var owned bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_devices WHERE tenant_id=$1 AND id=$2)`, tenantID, targetID).Scan(&owned); err != nil {
					return err
				}
				if !owned {
					return ErrMDMDeviceNotFound
				}
				return ErrMobileRecoveryUnavailable
			}
			if err != nil {
				return err
			}
			target, version = &found, &next
			label, platform, maxUses, ttl = "Android device recovery", "android", 1, 15*time.Minute
		}
		expiresAt := time.Now().UTC().Add(ttl)
		err := tx.QueryRowContext(ctx, `
			INSERT INTO mdm_enrollment_tokens
				(tenant_id,token_digest,label,platform,max_uses,expires_at,created_by,target_device_id,recovery_version)
			VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,0),$8,$9)
			RETURNING id,tenant_id,label,platform,used_count,max_uses,expires_at,created_by,created_at,target_device_id
		`, tenantID, digest[:], label, platform, maxUses, expiresAt, createdBy, target, version).Scan(
			&grant.ID, &grant.TenantID, &grant.Label, &grant.Platform, &grant.UsedCount, &grant.MaxUses,
			&grant.ExpiresAt, &grant.CreatedBy, &grant.CreatedAt, &grant.TargetDeviceID,
		)
		if err != nil {
			return err
		}
		return auditMobileEnrollment(ctx, tx, tenantID, "MDM_ENROLL_TOKEN_CREATE",
			fmt.Sprintf("grant_id=%d recovery_device_id=%d", grant.ID, targetID), actor)
	})
	if err != nil {
		return EnrollmentToken{}, err
	}
	grant.Token, grant.Status = raw, "active"
	return grant, nil
}

func ListEnrollmentTokens(ctx context.Context, tenantID int) ([]EnrollmentToken, error) {
	out := []EnrollmentToken{}
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT g.id,g.tenant_id,g.label,g.platform,g.used_count,g.max_uses,g.expires_at,g.created_by,g.created_at,g.target_device_id,
				CASE
					WHEN g.max_uses IS NOT NULL AND g.used_count>=g.max_uses THEN 'used'
					WHEN g.expires_at<=NOW() THEN 'expired'
					WHEN g.target_device_id IS NOT NULL AND (d.recovery_version<>g.recovery_version OR d.status<>'unenrolled') THEN 'superseded'
					ELSE 'active'
				END
			FROM mdm_enrollment_tokens AS g
			LEFT JOIN mdm_devices AS d ON d.id=g.target_device_id AND d.tenant_id=g.tenant_id
			WHERE g.tenant_id=$1 ORDER BY g.created_at DESC,g.id DESC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var grant EnrollmentToken
			if err := rows.Scan(&grant.ID, &grant.TenantID, &grant.Label, &grant.Platform, &grant.UsedCount, &grant.MaxUses,
				&grant.ExpiresAt, &grant.CreatedBy, &grant.CreatedAt, &grant.TargetDeviceID, &grant.Status); err != nil {
				return err
			}
			out = append(out, grant)
		}
		return rows.Err()
	})
	return out, err
}

func RevokeEnrollmentToken(ctx context.Context, tenantID, id int, actor string) error {
	return database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var deleted int
		err := tx.QueryRowContext(ctx, `DELETE FROM mdm_enrollment_tokens WHERE tenant_id=$1 AND id=$2 RETURNING id`, tenantID, id).Scan(&deleted)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrMobileGrantNotFound
		}
		if err != nil {
			return err
		}
		return auditMobileEnrollment(ctx, tx, tenantID, "MDM_ENROLL_TOKEN_REVOKE", fmt.Sprintf("grant_id=%d", id), actor)
	})
}

type SelfEnrollResult struct {
	DeviceID   int
	AgentToken string
	AgentID    int
}

// SelfEnrollDevice claims the grant and changes the linked credential in one transaction.
func SelfEnrollDevice(ctx context.Context, enrollToken string, d MDMDevice) (SelfEnrollResult, error) {
	credential, err := generateToken()
	if err != nil {
		return SelfEnrollResult{}, err
	}
	credentialDigest := sha256.Sum256([]byte(credential))
	grantDigest := sha256.Sum256([]byte(enrollToken))
	tx, err := database.DB.BeginTx(ctx, nil)
	if err != nil {
		return SelfEnrollResult{}, err
	}
	defer tx.Rollback()

	var grantID, targetID int
	var version int64
	err = tx.QueryRowContext(ctx, `
		UPDATE mdm_enrollment_tokens AS e SET used_count=used_count+1
		WHERE e.token_digest=$1 AND e.platform IN ('android','any')
		  AND (e.expires_at IS NULL OR e.expires_at>NOW())
		  AND (e.max_uses IS NULL OR e.used_count<e.max_uses)
		  AND EXISTS (SELECT 1 FROM tenants t WHERE t.id=e.tenant_id AND t.is_active)
		RETURNING e.tenant_id,e.id,COALESCE(e.target_device_id,0),COALESCE(e.recovery_version,0)
	`, grantDigest[:]).Scan(&d.TenantID, &grantID, &targetID, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return SelfEnrollResult{}, ErrMobileEnrollmentRejected
	}
	if err != nil {
		return SelfEnrollResult{}, err
	}
	if err := database.SetTenantLocal(ctx, tx, d.TenantID); err != nil {
		return SelfEnrollResult{}, err
	}

	var agentID int
	action := "MDM_SELF_ENROLL"
	if targetID != 0 {
		action = "MDM_RECOVERY"
		err = prepareMDMRecovery(ctx, tx, &d, targetID, version, credentialDigest[:], &agentID)
	} else {
		// Edge identifiers come from the server, independently of Android metadata.
		d.UDID = "xcloak-mdm:" + rand.Text()
		err = tx.QueryRowContext(ctx, `
			INSERT INTO agents (tenant_id,machine_id,hostname,os,platform_category,status,token_digest,last_seen)
			VALUES ($1,$2,COALESCE(NULLIF($3,''),'Android device'),'android','android','online',$4,NOW() AT TIME ZONE 'UTC')
			RETURNING id
		`, d.TenantID, d.UDID, d.DeviceName, credentialDigest[:]).Scan(&agentID)
	}
	if err != nil {
		return SelfEnrollResult{}, err
	}
	d.AgentID = &agentID
	deviceID, err := upsertMDMDevice(ctx, tx, d, true)
	if err != nil {
		return SelfEnrollResult{}, mapMobileIdentityError(err)
	}
	if err := auditMobileEnrollment(ctx, tx, d.TenantID, action,
		fmt.Sprintf("device_id=%d agent_id=%d grant_id=%d", deviceID, agentID, grantID), "mobile agent"); err != nil {
		return SelfEnrollResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return SelfEnrollResult{}, err
	}
	return SelfEnrollResult{DeviceID: deviceID, AgentToken: credential, AgentID: agentID}, nil
}

// Recovery locks the agent before the device, matching check-in and offboarding.
func prepareMDMRecovery(ctx context.Context, tx *sql.Tx, d *MDMDevice, targetID int, version int64, digest []byte, agentID *int) error {
	err := tx.QueryRowContext(ctx, `
		SELECT agent_id FROM mdm_devices
		WHERE tenant_id=$1 AND id=$2 AND agent_id IS NOT NULL AND platform='android'
	`, d.TenantID, targetID).Scan(agentID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMobileRecoveryUnavailable
	}
	if err != nil {
		return err
	}

	var found int
	err = tx.QueryRowContext(ctx, `
		UPDATE agents SET token_digest=$3,credential_rotated_at=clock_timestamp(),hostname=COALESCE(NULLIF($4,''),hostname)
		WHERE tenant_id=$1 AND id=$2 AND token_digest IS NULL
		RETURNING id
	`, d.TenantID, *agentID, digest, d.DeviceName).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMobileRecoveryUnavailable
	}
	if err != nil {
		return err
	}

	err = tx.QueryRowContext(ctx, `
		UPDATE mdm_devices SET recovery_version=recovery_version+1
		WHERE tenant_id=$1 AND id=$2 AND agent_id=$3 AND recovery_version=$4 AND status='unenrolled'
		RETURNING udid
	`, d.TenantID, targetID, *agentID, version).Scan(&d.UDID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMobileRecoveryUnavailable
	}
	return err
}

func mapMobileIdentityError(err error) error {
	var constraint *pq.Error
	if errors.As(err, &constraint) && constraint.Code == "23505" && constraint.Constraint == "mdm_devices_device_identity_key" {
		return ErrMobileIdentityConflict
	}
	return err
}

func auditMobileEnrollment(ctx context.Context, tx *sql.Tx, tenantID int, action, details, actor string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (tenant_id,action,details,username) VALUES ($1,$2,$3,left($4,100))
	`, tenantID, action, details, actor)
	return err
}
