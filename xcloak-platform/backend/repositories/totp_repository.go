package repositories

import (
	"context"
	"time"

	"github.com/lib/pq"

	"xcloak-platform/database"
)

type TOTPState struct {
	Enabled           bool
	Locked            bool
	StoredSecret      string
	SetupExpiresAt    *time.Time
	RecoveryRemaining int
}

func GetTOTPState(ctx context.Context, userID, tenantID int, version int64) (TOTPState, error) {
	var state TOTPState
	err := database.DB.QueryRowContext(ctx, `
		SELECT COALESCE(totp_enabled, FALSE), COALESCE(totp_locked_until > NOW(), FALSE),
		       COALESCE(totp_secret, ''), totp_setup_expires_at, cardinality(totp_recovery_hashes)
		FROM users
		WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active
	`, userID, tenantID, version).Scan(&state.Enabled, &state.Locked, &state.StoredSecret, &state.SetupExpiresAt, &state.RecoveryRemaining)
	return state, err
}

func StartTOTPEnrollment(ctx context.Context, userID, tenantID int, version int64, secret string) (time.Time, error) {
	var expiresAt time.Time
	err := database.DB.QueryRowContext(ctx, `
		UPDATE users
		SET totp_secret=$4, totp_verified=FALSE, totp_setup_expires_at=NOW() + INTERVAL '10 minutes'
		WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active
		  AND NOT COALESCE(totp_enabled, FALSE)
		RETURNING totp_setup_expires_at
	`, userID, tenantID, version, secret).Scan(&expiresAt)
	return expiresAt, err
}

func EnableTOTP(ctx context.Context, userID, tenantID int, version int64, storedSecret string, step int64, recoveryDigests []string) (int64, error) {
	var nextVersion int64
	err := database.DB.QueryRowContext(ctx, `
		UPDATE users
		SET totp_enabled=TRUE, totp_verified=TRUE, totp_setup_expires_at=NULL, totp_last_used_step=$5,
			totp_failed_attempts=0, totp_failure_expires_at=NULL, totp_locked_until=NULL,
			totp_recovery_hashes=$6, totp_replacement_token_hash=NULL, totp_replacement_secret=NULL
		WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active AND totp_secret=$4
		  AND NOT COALESCE(totp_enabled, FALSE) AND totp_setup_expires_at > NOW()
		RETURNING session_version
	`, userID, tenantID, version, storedSecret, step, pq.Array(recoveryDigests)).Scan(&nextVersion)
	return nextVersion, err
}

func DisableTOTP(ctx context.Context, userID, tenantID int, version int64, storedSecret string, step int64) (int64, error) {
	var nextVersion int64
	err := database.DB.QueryRowContext(ctx, `
		UPDATE users
		SET totp_enabled=FALSE, totp_secret=NULL, totp_verified=FALSE,
		    totp_setup_expires_at=NULL, totp_last_used_step=-1,
		    totp_failed_attempts=0, totp_failure_expires_at=NULL, totp_locked_until=NULL,
		    totp_recovery_hashes='{}', totp_replacement_token_hash=NULL, totp_replacement_secret=NULL
		WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active AND totp_secret=$4
		  AND totp_enabled AND totp_last_used_step < $5
		  AND (totp_locked_until IS NULL OR totp_locked_until <= NOW())
		  AND NOT EXISTS (SELECT 1 FROM tenant_security_policy WHERE tenant_id=$2 AND mfa_required)
		RETURNING session_version
	`, userID, tenantID, version, storedSecret, step).Scan(&nextVersion)
	return nextVersion, err
}

func ConsumeTOTPStep(ctx context.Context, userID, tenantID int, version int64, storedSecret string, step int64) error {
	var id int
	return database.DB.QueryRowContext(ctx, `
		UPDATE users SET totp_last_used_step=$5,
			totp_failed_attempts=0, totp_failure_expires_at=NULL, totp_locked_until=NULL
		WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active AND totp_secret=$4
		  AND totp_enabled AND totp_last_used_step < $5
		  AND (totp_locked_until IS NULL OR totp_locked_until <= NOW())
		RETURNING id
	`, userID, tenantID, version, storedSecret, step).Scan(&id)
}

// RecordTOTPFailure serializes incorrect codes against the account's lockout
// policy. Code acceptance checks the same lock in its conditional update.
func RecordTOTPFailure(ctx context.Context, userID, tenantID int, version int64, limit, lockMinutes int) error {
	var id int
	return database.DB.QueryRowContext(ctx, `
		WITH attempt AS (
			SELECT id, CASE
				WHEN totp_locked_until IS NULL AND totp_failure_expires_at > NOW()
				THEN totp_failed_attempts + 1 ELSE 1
			END AS count
			FROM users
			WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active AND totp_enabled
			  AND (totp_locked_until IS NULL OR totp_locked_until <= NOW())
			FOR UPDATE
		)
		UPDATE users u
		SET totp_failed_attempts=attempt.count,
			totp_failure_expires_at=NOW() + INTERVAL '15 minutes',
			totp_locked_until=CASE WHEN attempt.count >= $4 THEN NOW() + make_interval(mins => $5) END
		FROM attempt WHERE u.id=attempt.id
		RETURNING u.id
	`, userID, tenantID, version, max(limit, 3), max(lockMinutes, 1)).Scan(&id)
}
