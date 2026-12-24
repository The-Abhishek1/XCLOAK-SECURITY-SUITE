package repositories

import (
	"context"
	"database/sql"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// InitialUserSetupComplete recognizes accounts from older installation paths.
func InitialUserSetupComplete(ctx context.Context, tx *sql.Tx, tenantID int) (bool, error) {
	var initialized bool
	err := tx.QueryRowContext(ctx, `
		SELECT initial_setup_completed_at IS NOT NULL
		    OR EXISTS (SELECT 1 FROM users WHERE tenant_id = $1)
		FROM tenants WHERE id = $1`, tenantID).Scan(&initialized)
	return initialized, err
}

func CreateUser(user models.User) error {

	query := `
	INSERT INTO users
	(username,email,password_hash,role)
	VALUES ($1,$2,$3,$4)
	`

	_, err := database.DB.Exec(
		query,
		user.Username,
		user.Email,
		user.PasswordHash,
		user.Role,
	)

	return err
}

func GetUserByUsername(
	username string,
) (*models.User, error) {

	var user models.User

	query := `
	SELECT
	id,
	username,
	email,
	password_hash,
	role,
	tenant_id,
	is_platform_admin,
	is_active
	FROM users
	WHERE username = $1
	`

	err := database.DB.QueryRow(
		query,
		username,
	).Scan(
		&user.ID,
		&user.Username,
		&user.Email,
		&user.PasswordHash,
		&user.Role,
		&user.TenantID,
		&user.IsPlatformAdmin,
		&user.IsActive,
	)

	if err != nil {
		return nil, err
	}

	return &user, nil
}

// GetUserByUsernameOrEmail looks up a user by username OR email (whichever matches).
// Used by Login so callers can supply either field.
// GetUserByUsernameOrEmail looks up a user before their tenant is known —
// which is inherent to login (you can't scope-by-tenant a query whose whole
// purpose is to discover which tenant a username belongs to). Routed through
// the auth_find_user() SECURITY DEFINER function rather than a raw SELECT
// against users, which is RLS-protected like every other tenant-scoped
// table: a plain query here would return zero rows for every login attempt
// since app.tenant_id can't be set before this lookup resolves it.
func GetUserByUsernameOrEmail(usernameOrEmail string) (*models.User, error) {
	var user models.User
	err := database.DB.QueryRow(`
		SELECT found.id, found.username, found.email, found.password_hash, found.role,
		       found.tenant_id, found.is_platform_admin, found.is_active,
		       found.totp_enabled, found.password_changed_at, users.session_version
		FROM auth_find_user($1) AS found JOIN users ON users.id=found.id
	`, usernameOrEmail).Scan(
		&user.ID,
		&user.Username,
		&user.Email,
		&user.PasswordHash,
		&user.Role,
		&user.TenantID,
		&user.IsPlatformAdmin,
		&user.IsActive,
		&user.TotpEnabled,
		&user.PasswordChangedAt,
		&user.SessionVersion,
	)
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// GetUserByEmailAndTenant looks up a user by email scoped to a specific
// tenant — used by OIDC SSO login, where the IdP's email claim must match
// an existing account within the tenant the SSO flow was started for (no
// auto-provisioning).
func GetUserByEmailAndTenant(email string, tenantID int) (*models.User, error) {

	var user models.User

	query := `
	SELECT
	id,
	username,
	email,
	password_hash,
	role,
	tenant_id,
	is_platform_admin,
	is_active,
	session_version
	FROM users
	WHERE email = $1 AND tenant_id = $2
	`

	err := database.DB.QueryRow(
		query,
		email,
		tenantID,
	).Scan(
		&user.ID,
		&user.Username,
		&user.Email,
		&user.PasswordHash,
		&user.Role,
		&user.TenantID,
		&user.IsPlatformAdmin,
		&user.IsActive,
		&user.SessionVersion,
	)

	if err != nil {
		return nil, err
	}

	return &user, nil
}

// GetActiveUserSession resolves an account against the credential's version.
// The primary-key lookup is shared by access, refresh and TOTP completion.
func GetActiveUserSession(ctx context.Context, userID, tenantID int, version int64) (models.User, error) {
	return findActiveUserSession(ctx, "", userID, tenantID, version)
}

func GetActiveAccessSession(ctx context.Context, userID, tenantID int, version int64, sessionKey, tokenHash string) (models.User, error) {
	if sessionKey != "" {
		return findActiveUserSession(ctx, `AND EXISTS (
			SELECT 1 FROM sessions s WHERE s.session_key=$4 AND s.user_id=u.id AND s.tenant_id=u.tenant_id
			  AND s.account_version=u.session_version AND NOT s.revoked AND s.expires_at > NOW()
		)`, userID, tenantID, version, sessionKey)
	}
	// Pre-upgrade access tokens can finish their existing lifetime, unless
	// their recorded session has been revoked. They cannot be refreshed.
	return findActiveUserSession(ctx, `AND NOT EXISTS (
		SELECT 1 FROM sessions s WHERE s.token_hash=$4 AND s.user_id=u.id AND s.tenant_id=u.tenant_id AND s.revoked
	)`, userID, tenantID, version, tokenHash)
}

func findActiveUserSession(ctx context.Context, sessionCondition string, args ...any) (models.User, error) {
	var user models.User
	// #nosec G202 -- SQL concatenation uses internal clause builders; user values stay parameterized
	err := database.DB.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.role, u.tenant_id, u.is_platform_admin,
		       COALESCE(u.totp_enabled, FALSE), u.session_version, COALESCE(p.mfa_required, FALSE)
		FROM users u JOIN tenants t ON t.id=u.tenant_id
		LEFT JOIN tenant_security_policy p ON p.tenant_id=u.tenant_id
		WHERE u.id=$1 AND u.tenant_id=$2 AND u.session_version=$3 AND u.is_active AND t.is_active
	`+sessionCondition, args...).Scan(&user.ID, &user.Username, &user.Role, &user.TenantID,
		&user.IsPlatformAdmin, &user.TotpEnabled, &user.SessionVersion, &user.MFARequired)
	return user, err
}
