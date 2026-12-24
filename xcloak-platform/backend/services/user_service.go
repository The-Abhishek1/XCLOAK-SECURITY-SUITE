package services

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"xcloak-platform/auth"
	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// ValidatePasswordComplexity returns an error when a password fails a
// tenant's configured requirements (Settings' Authentication page —
// min_password_length/require_special_chars/require_numbers). Uppercase and
// lowercase are always required regardless of policy; length, digit, and
// special-character requirements are tenant-configurable.
func ValidatePasswordComplexity(password string, policy models.TenantSecurityPolicy) error {
	minLen := policy.MinPasswordLength
	if minLen < 8 {
		minLen = 8
	}
	if len(password) < minLen {
		return fmt.Errorf("password must be at least %d characters", minLen)
	}
	var hasUpper, hasLower, hasDigit, hasSpecial bool
	for _, ch := range password {
		switch {
		case ch >= 'A' && ch <= 'Z':
			hasUpper = true
		case ch >= 'a' && ch <= 'z':
			hasLower = true
		case ch >= '0' && ch <= '9':
			hasDigit = true
		default:
			hasSpecial = true
		}
	}
	if !hasUpper || !hasLower {
		return errors.New("password must contain at least one uppercase letter and one lowercase letter")
	}
	if policy.RequireNumbers && !hasDigit {
		return errors.New("password must contain at least one digit")
	}
	if policy.RequireSpecialChars && !hasSpecial {
		return errors.New("password must contain at least one special character")
	}
	return nil
}

// LoginUser verifies the password against the same account snapshot used
// to establish the session version. A concurrent account change invalidates it.
func LoginUser(ctx context.Context, user *models.User, password string) (models.User, error) {
	if user == nil || !user.IsActive || !auth.VerifyPassword(password, user.PasswordHash) {
		return models.User{}, errors.New("invalid credentials")
	}
	return repositories.GetActiveUserSession(ctx, user.ID, user.TenantID, user.SessionVersion)
}

// ChangePassword updates a user's password after verifying the current one.
func ChangePassword(userID int, currentPassword, newPassword string) error {
	var hash string
	var tenantID int
	err := database.DB.QueryRow(
		`SELECT password_hash, tenant_id FROM users WHERE id=$1`, userID,
	).Scan(&hash, &tenantID)
	if err != nil {
		return errors.New("user not found")
	}

	if !auth.VerifyPassword(currentPassword, hash) {
		return errors.New("current password is incorrect")
	}

	policy, _ := repositories.GetSecurityPolicy(tenantID) // #nosec G104 -- error is intentionally ignored at this call site
	if err := ValidatePasswordComplexity(newPassword, policy); err != nil {
		return err
	}

	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}

	var revoked []repositories.RevokedSession
	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		if _, err := tx.Exec(
			`UPDATE users SET password_hash=$1, password_changed_at=NOW(), session_version=session_version+1 WHERE id=$2 AND tenant_id=$3`,
			newHash, userID, tenantID,
		); err != nil {
			return err
		}
		rows, err := tx.Query(
			`UPDATE sessions SET revoked=true, refresh_token_hash=NULL WHERE tenant_id=$1 AND user_id=$2 AND NOT revoked RETURNING token_hash, expires_at`,
			tenantID, userID,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s repositories.RevokedSession
			if err := rows.Scan(&s.Hash, &s.ExpiresAt); err == nil {
				revoked = append(revoked, s)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, s := range revoked {
		RevokeTokenHash(s.Hash, s.ExpiresAt)
	}
	LogEvent("PASSWORD_CHANGE", "User changed password", fmt.Sprintf("user_id:%d", userID))
	return nil
}

type UserInvitation struct {
	Link      string
	ExpiresAt time.Time
}

var ErrInvitationConflict = errors.New("a user with that username or email already exists")

// InviteUser stores the account and its one-use password link together. If
// email cannot be delivered, the same link can be shared by the administrator.
func InviteUser(ctx context.Context, username, email, role string, tenantID int) (UserInvitation, error) {
	if !IsValidRole(role, tenantID) {
		return UserInvitation{}, errors.New("invalid user role")
	}
	if !CheckUserLimit(tenantID) {
		return UserInvitation{}, errors.New("user seat limit reached for your active plan or license")
	}

	var placeholder, secret [32]byte
	if _, err := rand.Read(placeholder[:]); err != nil {
		return UserInvitation{}, err
	}
	if _, err := rand.Read(secret[:]); err != nil {
		return UserInvitation{}, err
	}
	hash, err := auth.HashPassword(hex.EncodeToString(placeholder[:]))
	if err != nil {
		return UserInvitation{}, err
	}
	token := hex.EncodeToString(secret[:])
	cfg := LoadSMTPConfigForTenant(tenantID)
	expires := time.Now().UTC().Add(24 * time.Hour)
	if cfg == nil {
		expires = time.Now().UTC().Add(7 * 24 * time.Hour)
	}

	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		var id int
		return tx.QueryRowContext(ctx, `
			INSERT INTO users (username, email, password_hash, role, tenant_id, is_active, password_reset_token, password_reset_expiry, invitation_pending)
			VALUES ($1, $2, $3, $4, $5, TRUE, $6, $7, TRUE)
			ON CONFLICT DO NOTHING RETURNING id
		`, username, email, hash, role, tenantID, token, expires).Scan(&id)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return UserInvitation{}, ErrInvitationConflict
	}
	if err != nil {
		return UserInvitation{}, err
	}
	if cfg != nil && SendInviteEmail(cfg, email, username, role, token) == nil {
		return UserInvitation{ExpiresAt: expires}, nil
	}
	return UserInvitation{Link: appURL() + "/reset-password?token=" + token, ExpiresAt: expires}, nil
}

// InviteUserDirectly creates a user account without sending an email — used
// by OIDC JIT provisioning where the user authenticates via IdP and doesn't
// need a password-reset link to claim their account. On username collision,
// it generates a unique username and inserts a new row rather than modifying
// or renaming any existing user.
func InviteUserDirectly(username, email, role string, tenantID int) error {
	if !CheckUserLimit(tenantID) {
		return errors.New("user seat limit reached for your active plan or license")
	}
	placeholder := make([]byte, 32)
	if _, err := rand.Read(placeholder); err != nil {
		return err
	}
	hash, err := auth.HashPassword(hex.EncodeToString(placeholder))
	if err != nil {
		return err
	}
	err = database.WithTenantTx(context.Background(), tenantID, func(tx *sql.Tx) error {
		candidate := username
		for attempt := 0; attempt < 8; attempt++ {
			var id int
			insErr := tx.QueryRow(`
				INSERT INTO users (username, email, password_hash, role, tenant_id, is_active)
				VALUES ($1, $2, $3, $4, $5, TRUE)
				ON CONFLICT (username) DO NOTHING
				RETURNING id
			`, candidate, email, hash, role, tenantID).Scan(&id)
			if insErr == nil {
				return nil
			}
			if !errors.Is(insErr, sql.ErrNoRows) {
				return insErr
			}
			var suffix [4]byte
			if _, rerr := rand.Read(suffix[:]); rerr != nil {
				return rerr
			}
			candidate = fmt.Sprintf("%s_%s", username, hex.EncodeToString(suffix[:]))
		}
		return errors.New("unable to allocate unique username for JIT user")
	})
	if err != nil {
		return err
	}
	LogEvent("JIT_PROVISION", "JIT provisioned "+email+" as "+role, fmt.Sprintf("tenant_id:%d", tenantID))
	return nil
}

// RequestPasswordReset generates a reset token and sends an email.
// Always returns success message even if email not found (prevents user enumeration).
func RequestPasswordReset(email string) error {
	var userID int
	var username string
	var tenantID int
	err := database.DB.QueryRow(
		`SELECT id, username, tenant_id FROM users WHERE email=$1 AND is_active=TRUE`, email,
	).Scan(&userID, &username, &tenantID)

	if err != nil {
		// Don't reveal if email exists
		return nil
	}
	cfg := LoadSMTPConfigForTenant(tenantID)
	if cfg == nil {
		return nil
	}

	// Generate secure random token
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	token := hex.EncodeToString(b)
	expiry := time.Now().Add(1 * time.Hour)

	result, err := database.DB.Exec(`
		UPDATE users
		SET password_reset_token=$1, password_reset_expiry=$2
		WHERE id=$3 AND tenant_id=$4 AND is_active
	`, token, expiry, userID, tenantID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed == 0 {
		return err
	}

	return SendPasswordResetEmail(cfg, email, username, token)
}

// ResetPassword validates the reset token and sets the new password. The
// token is looked up first so the tenant's own password policy (not a
// fixed global one) governs complexity — password_reset_token doesn't
// reveal which tenant issued it without this lookup.
func ResetPassword(ctx context.Context, token, newPassword string) error {
	if len(token) != 64 {
		return errors.New("invalid or expired reset token")
	}
	if _, err := hex.DecodeString(token); err != nil {
		return errors.New("invalid or expired reset token")
	}
	var userID, tenantID int
	err := database.DB.QueryRowContext(ctx, `
		SELECT id, tenant_id FROM users
		WHERE password_reset_token=$1 AND password_reset_expiry > NOW() AND is_active
	`, token).Scan(&userID, &tenantID)
	if err != nil {
		return errors.New("invalid or expired reset token")
	}

	policy, err := repositories.GetSecurityPolicy(tenantID)
	if err != nil {
		return errors.New("unable to check password policy")
	}
	if err := ValidatePasswordComplexity(newPassword, policy); err != nil {
		return err
	}

	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}
	var revoked []repositories.RevokedSession
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `
			UPDATE users
			SET password_hash=$1, password_reset_token=NULL, password_reset_expiry=NULL,
			    password_changed_at=NOW(), invitation_pending=FALSE, session_version=session_version+1
			WHERE id=$2 AND tenant_id=$3 AND password_reset_token=$4 AND password_reset_expiry > NOW() AND is_active
		`, newHash, userID, tenantID, token)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("invalid or expired reset token")
		}
		rows, err := tx.QueryContext(ctx, `
			UPDATE sessions SET revoked=true, refresh_token_hash=NULL
			WHERE tenant_id=$1 AND user_id=$2 AND NOT revoked
			RETURNING token_hash, expires_at
		`, tenantID, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s repositories.RevokedSession
			if err := rows.Scan(&s.Hash, &s.ExpiresAt); err == nil {
				revoked = append(revoked, s)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, s := range revoked {
		RevokeTokenHash(s.Hash, s.ExpiresAt)
	}
	LogTenantEvent(tenantID, "PASSWORD_RESET", "Password set via one-use link", fmt.Sprintf("user_id:%d", userID))
	return nil
}

// GetUserProfile returns profile info for the current user including their
// tenant name and slug — the frontend needs both to show the org context in
// the sidebar and to build the SSO test-login URL.
func GetUserProfile(userID int) (map[string]interface{}, error) {
	var username, email, role string
	var isActive, isPlatformAdmin bool
	var lastLogin *time.Time
	var createdAt *time.Time
	var totpEnabled bool
	var tenantID int
	var tenantName, tenantSlug string

	err := database.DB.QueryRow(`
		SELECT u.username, COALESCE(u.email,''), u.role, u.is_active,
		       u.last_login, u.created_at,
		       COALESCE(u.totp_enabled, FALSE), u.is_platform_admin,
		       u.tenant_id, t.name, t.slug
		FROM users u
		JOIN tenants t ON t.id = u.tenant_id
		WHERE u.id=$1
	`, userID).Scan(
		&username, &email, &role, &isActive, &lastLogin, &createdAt,
		&totpEnabled, &isPlatformAdmin, &tenantID, &tenantName, &tenantSlug,
	)

	if err != nil {
		return nil, err
	}

	return map[string]interface{}{
		"id":                userID,
		"username":          username,
		"email":             email,
		"role":              role,
		"is_active":         isActive,
		"last_login":        lastLogin,
		"created_at":        createdAt,
		"totp_enabled":      totpEnabled,
		"is_platform_admin": isPlatformAdmin,
		"tenant_id":         tenantID,
		"tenant_name":       tenantName,
		"tenant_slug":       tenantSlug,
	}, nil
}

// RegisterUserFromAPI is the legacy registration path for standalone deployments.
func RegisterUserFromAPI(ctx context.Context, username, email, password string) error {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}

	const defaultTenant = 1
	return database.WithTenantTx(ctx, defaultTenant, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT id FROM tenants WHERE id = $1 FOR UPDATE", defaultTenant); err != nil {
			return err
		}
		initialized, err := repositories.InitialUserSetupComplete(ctx, tx, defaultTenant)
		if err != nil {
			return err
		}
		role := "analyst"
		if !initialized {
			role = "admin"
			if _, err := tx.ExecContext(ctx, `
				UPDATE tenants SET initial_setup_completed_at = now() WHERE id = $1`, defaultTenant); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO users (tenant_id, username, email, password_hash, role, is_active)
			VALUES ($1, $2, $3, $4, $5, TRUE)
		`, defaultTenant, username, email, hash, role)
		return err
	})
}
