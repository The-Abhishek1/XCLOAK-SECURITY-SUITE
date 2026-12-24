package repositories

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

var ErrAPIKeyNotFound = errors.New("api key not found")
var ErrAPIKeyRoleNotFound = errors.New("choose a built-in role or an existing custom role in this organization")

// apiKeyRoleUnavailable rejects deleted custom roles, even if their name is reused.
// #nosec G101 -- SQL predicate, not a credential
const apiKeyRoleUnavailable = `(k.role NOT IN ('admin', 'analyst', 'viewer') AND
	NOT EXISTS (SELECT 1 FROM custom_roles r WHERE r.id = k.custom_role_id
		AND r.tenant_id = k.tenant_id AND r.name = k.role))`

func CreateAPIKey(tenantID int, label, keyHash, keyPrefix, role, createdBy string, expiresAt *time.Time) (*models.APIKey, error) {
	k := models.APIKey{
		TenantID: tenantID, Label: label, KeyPrefix: keyPrefix,
		Role: role, CreatedBy: createdBy, ExpiresAt: expiresAt,
	}
	err := database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		err := tx.QueryRow(`
			INSERT INTO api_keys (tenant_id, label, key_hash, key_prefix, role, created_by, expires_at, custom_role_id)
			SELECT $1::bigint, $2, $3, $4, $5::text, $6, $7, r.id
			FROM (SELECT 1) AS input
			LEFT JOIN custom_roles r ON r.tenant_id = $1 AND r.name = $5 AND $5 NOT IN ('admin', 'analyst', 'viewer')
			WHERE r.id IS NOT NULL OR $5 IN ('admin', 'analyst', 'viewer')
			RETURNING id, created_at
		`, tenantID, label, keyHash, keyPrefix, role, createdBy, expiresAt).Scan(&k.ID, &k.CreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAPIKeyRoleNotFound
		}
		if err != nil {
			return err
		}
		details := fmt.Sprintf("key id %d (%s role)", k.ID, role)
		return recordAPIKeyAudit(tx, tenantID, "CREATE_API_KEY", details, createdBy)
	})
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func GetAPIKeysByTenant(tenantID int) ([]models.APIKey, error) {
	rows, err := database.DB.Query(`
		SELECT k.id, k.tenant_id, k.label, k.key_prefix, k.role, k.created_by, k.created_at,
		       k.expires_at, k.revoked_at, k.last_used_at, `+apiKeyRoleUnavailable+`
		FROM api_keys k
		WHERE k.tenant_id = $1
		ORDER BY k.created_at DESC, k.id DESC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	keys := []models.APIKey{}
	for rows.Next() {
		var k models.APIKey
		if err := rows.Scan(&k.ID, &k.TenantID, &k.Label, &k.KeyPrefix, &k.Role, &k.CreatedBy,
			&k.CreatedAt, &k.ExpiresAt, &k.RevokedAt, &k.LastUsedAt, &k.RoleUnavailable); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func GetAPIKeyByHash(keyHash string) (*models.APIKey, error) {
	var k models.APIKey
	err := database.DB.QueryRow(`
		SELECT k.id, k.tenant_id, k.label, k.role, k.created_by, k.created_at,
		       k.expires_at, k.revoked_at, k.last_used_at, `+apiKeyRoleUnavailable+`
		FROM api_keys k
		JOIN tenants t ON t.id = k.tenant_id AND t.is_active
		WHERE k.key_hash = $1
	`, keyHash).Scan(&k.ID, &k.TenantID, &k.Label, &k.Role, &k.CreatedBy,
		&k.CreatedAt, &k.ExpiresAt, &k.RevokedAt, &k.LastUsedAt, &k.RoleUnavailable)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPIKeyNotFound
	}
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func RevokeAPIKey(id, tenantID int, revokedBy string) error {
	return database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		var keyID int
		err := tx.QueryRow(`
			UPDATE api_keys SET revoked_at = NOW()
			WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL
			RETURNING id
		`, id, tenantID).Scan(&keyID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAPIKeyNotFound
		}
		if err != nil {
			return err
		}
		return recordAPIKeyAudit(tx, tenantID, "REVOKE_API_KEY", fmt.Sprintf("key id %d", keyID), revokedBy)
	})
}

func recordAPIKeyAudit(tx *sql.Tx, tenantID int, action, details, actor string) error {
	_, err := tx.Exec(`
		INSERT INTO audit_logs (tenant_id, action, details, username)
		VALUES ($1, $2, $3, left($4, 100))
	`, tenantID, action, details, actor)
	return err
}

func TouchAPIKeyLastUsed(id int) {
	// #nosec G104 -- error is intentionally ignored at this call site
	_, _ = database.DB.Exec(`
		UPDATE api_keys SET last_used_at = NOW()
		WHERE id = $1 AND revoked_at IS NULL
			AND (last_used_at IS NULL OR last_used_at <= NOW() - INTERVAL '1 minute')
	`, id)
}
