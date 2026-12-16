package repositories

import (
	"context"

	"github.com/lib/pq"

	"xcloak-platform/database"
)

func ReplaceRecoveryCodes(ctx context.Context, userID, tenantID int, version int64, storedSecret string, step int64, digests []string) (int64, error) {
	var nextVersion int64
	err := database.DB.QueryRowContext(ctx, `
		UPDATE users
		SET totp_recovery_hashes=$6, totp_last_used_step=$5, session_version=session_version+1,
		    totp_replacement_token_hash=NULL, totp_replacement_secret=NULL,
		    totp_failed_attempts=0, totp_failure_expires_at=NULL, totp_locked_until=NULL
		WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active AND totp_enabled
		  AND totp_secret=$4 AND totp_last_used_step < $5
		  AND (totp_locked_until IS NULL OR totp_locked_until <= NOW())
		RETURNING session_version
	`, userID, tenantID, version, storedSecret, step, pq.Array(digests)).Scan(&nextVersion)
	return nextVersion, err
}

func ConsumeRecoveryCode(ctx context.Context, userID, tenantID int, version int64, digest, grantHash string) error {
	var id int
	return database.DB.QueryRowContext(ctx, `
		UPDATE users
		SET totp_recovery_hashes=array_remove(totp_recovery_hashes, $4),
		    totp_replacement_token_hash=$5, totp_replacement_secret=NULL,
		    totp_failed_attempts=0, totp_failure_expires_at=NULL, totp_locked_until=NULL
		WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active AND totp_enabled
		  AND $4=ANY(totp_recovery_hashes) AND (totp_locked_until IS NULL OR totp_locked_until <= NOW())
		RETURNING id
	`, userID, tenantID, version, digest, grantHash).Scan(&id)
}

func StartTOTPReplacement(ctx context.Context, userID, tenantID int, version int64, grantHash, storedSecret string) error {
	var id int
	return database.DB.QueryRowContext(ctx, `
		UPDATE users SET totp_replacement_secret=$5
		WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active AND totp_enabled
		  AND totp_replacement_token_hash=$4 AND (totp_locked_until IS NULL OR totp_locked_until <= NOW())
		RETURNING id
	`, userID, tenantID, version, grantHash, storedSecret).Scan(&id)
}

func GetTOTPReplacementSecret(ctx context.Context, userID, tenantID int, version int64, grantHash string) (string, error) {
	var secret string
	err := database.DB.QueryRowContext(ctx, `
		SELECT totp_replacement_secret
		FROM users WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active AND totp_enabled
		  AND totp_replacement_token_hash=$4 AND totp_replacement_secret IS NOT NULL
	`, userID, tenantID, version, grantHash).Scan(&secret)
	return secret, err
}

func ConfirmTOTPReplacement(ctx context.Context, userID, tenantID int, version int64, grantHash, storedSecret string, step int64, digests []string) (int64, error) {
	var nextVersion int64
	err := database.DB.QueryRowContext(ctx, `
		UPDATE users
		SET totp_secret=totp_replacement_secret, totp_verified=TRUE, totp_setup_expires_at=NULL,
		    totp_last_used_step=$6, totp_recovery_hashes=$7,
		    totp_replacement_token_hash=NULL, totp_replacement_secret=NULL,
		    totp_failed_attempts=0, totp_failure_expires_at=NULL, totp_locked_until=NULL,
		    session_version=session_version+1
		WHERE id=$1 AND tenant_id=$2 AND session_version=$3 AND is_active AND totp_enabled
		  AND totp_replacement_token_hash=$4 AND totp_replacement_secret=$5
		  AND (totp_locked_until IS NULL OR totp_locked_until <= NOW())
		RETURNING session_version
	`, userID, tenantID, version, grantHash, storedSecret, step, pq.Array(digests)).Scan(&nextVersion)
	return nextVersion, err
}
